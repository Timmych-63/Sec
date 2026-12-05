"""Docker execution in a private per-run network; trusted tests via Docker CLI.
No target ports are published. The model and UI remain on the host.
"""
import os
import json
import uuid
import shutil
import subprocess
import threading
import time
import urllib.request

from .logs import logger

# Candidate docker CLI locations beyond PATH (Docker Desktop on Windows).
_DOCKER_CANDIDATES = [
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                 "Docker", "Docker", "resources", "bin", "docker.exe"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Docker", "resources", "bin", "docker.exe"),
]

_DOCKER_BIN = None


def docker_bin():
    """Path of the docker CLI, discovered once (PATH + Docker Desktop dirs)."""
    global _DOCKER_BIN
    if _DOCKER_BIN is not None:
        return _DOCKER_BIN
    found = shutil.which("docker")
    if not found:
        for cand in _DOCKER_CANDIDATES:
            if cand and os.path.isfile(cand):
                found = cand
                break
    _DOCKER_BIN = found or "docker"
    return _DOCKER_BIN


def docker_available():
    db = docker_bin()
    if not os.path.isfile(db):
        return False
    try:
        return subprocess.run([db, "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


def _host_bind_path(path):
    """Host path in the form Docker CLI accepts as a bind mount source."""
    return os.path.abspath(path).replace("\\", "/")


def _run(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


class HostServices:
    """Subprocess backend (the original runner.Services behaviour)."""

    def __init__(self, cfg, target_dir, log_path):
        from .runner import Services
        self._impl = Services(cfg, target_dir, log_path)
        self.mode = "host"

    def start_all(self):
        self._impl.start_all()

    def stop_all(self):
        self._impl.stop_all()

    def restart_all(self):
        self._impl.restart_all()


class DockerServices:
    def __init__(self, cfg, target_dir, log_path):
        self.cfg = cfg
        self.target_dir = target_dir
        self.log_path = log_path
        self.iso = cfg.get("isolation") or {}
        self.image = self.iso.get("image", "redblue-target:latest")
        self.prefix = "redblue-" + uuid.uuid4().hex[:12]
        self.net = self.prefix + "-net"
        self.runner = self.prefix + "-tests"
        self.containers = {}
        self.log_file = None
        self.mode = "docker"
        self.network_created = False
        self.runner_created = False

    def _ensure_network(self):
        opts = [docker_bin(), "network", "create", "--driver", "bridge",
                "--internal", "--ipv6=false", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                "-o", "com.docker.network.bridge.enable_ip_masquerade=false",
                self.net]
        cp = _run(opts, timeout=30)
        if cp.returncode:
            raise RuntimeError("internal network creation failed: " + cp.stderr[-400:])
        self.network_created = True
        cp = _run([docker_bin(), "network", "inspect", self.net], timeout=15)
        if cp.returncode:
            raise RuntimeError("cannot inspect private network")
        info = json.loads(cp.stdout)[0]
        if not info.get("Internal") or info.get("Options", {}).get(
                "com.docker.network.bridge.gateway_mode_ipv4") != "isolated":
            raise RuntimeError("private network invariant failed")
        logger.log("system", "private isolated network created: " + self.net)

    def ensure_image(self):
        cp = _run([docker_bin(), "image", "inspect", self.image], timeout=15)
        if cp.returncode == 0:
            return
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        df = os.path.join(root, "docker", "target.Dockerfile")
        cp = _run([docker_bin(), "build", "-f", df, "-t", self.image, root], timeout=900)
        if cp.returncode:
            raise RuntimeError("docker build failed: " + cp.stderr[-400:])

    def _limits(self):
        return ["--memory", str(self.iso.get("mem_limit", "512m")),
                "--cpus", str(self.iso.get("cpus", 1.0)),
                "--pids-limit", str(self.iso.get("pids_limit", 256)),
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]

    def _start_runner(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        args = [docker_bin(), "run", "-d", "--rm", "--name", self.runner,
                "--network", self.net, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "-v", _host_bind_path(os.path.join(root, "tests")) + ":/trusted/tests:ro",
                "-v", _host_bind_path(os.path.join(root, "checks")) + ":/trusted/checks:ro",
                "-e", "HTTP_PROXY=", "-e", "HTTPS_PROXY=", "-e", "ALL_PROXY=",
                "-e", "http_proxy=", "-e", "https_proxy=", "-e", "all_proxy=",
                "-w", "/"] + self._limits() + [self.image, "sleep", "infinity"]
        cp = _run(args, timeout=60)
        if cp.returncode:
            raise RuntimeError("trusted runner failed: " + cp.stderr[-400:])
        self.runner_created = True
        self.cfg["_docker_runner"] = self.runner

    def _stream(self, name, proc):
        for raw in iter(proc.stdout.readline, ""):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            try:
                self.log_file.write("[%s] %s: %s\n" %
                                    (time.strftime("%H:%M:%S"), name, line))
                self.log_file.flush()
            except Exception:
                pass
            logger.log("target", "%s: %s" % (name, line))

    def _wait_health(self, svc):
        url = "http://redblue-%s:%d%s" % (svc["name"], svc["port"], svc.get("health", "/health"))
        code = ("import sys, urllib.request as u; "
                "op=u.build_opener(u.ProxyHandler({})); "
                "sys.exit(0 if op.open(sys.argv[1],timeout=3).status==200 else 1)")
        deadline = time.monotonic() + float(self.iso.get("startup_timeout_s", 40))
        while time.monotonic() < deadline:
            try:
                cp = _run([docker_bin(), "exec", self.runner, "python3", "-I", "-c",
                           code, url], timeout=8)
                if cp.returncode == 0:
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.4)
        return False

    def _start_one(self, svc):
        name = "%s-%s" % (self.prefix, svc["name"])
        args = [docker_bin(), "run", "-d", "--rm", "--name", name,
                "--network", self.net, "--network-alias", "redblue-" + svc["name"],
                "-e", "SEC_TARGET_HOST=0.0.0.0"] + self._limits() + [
                "-v", _host_bind_path(self.target_dir) + ":/app", "-w", "/app",
                self.image] + list(svc["cmd"])
        cp = _run(args, timeout=60)
        if cp.returncode:
            raise RuntimeError("docker run failed: " + cp.stderr[-400:])
        self.containers[svc["name"]] = (name, cp.stdout.strip())
        lp = subprocess.Popen([docker_bin(), "logs", "-f", name],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace")
        threading.Thread(target=self._stream, args=(svc["name"], lp), daemon=True).start()
        if not self._wait_health(svc):
            cp = _run([docker_bin(), "logs", "--tail", "30", name], timeout=10)
            raise RuntimeError("internal health check failed: %s; %s" %
                               (name, (cp.stdout + cp.stderr)[-1000:]))
        logger.log("system", "internal health PASS: " + name)

    def start_all(self):
        self.log_file = open(self.log_path, "a", encoding="utf-8")
        try:
            self._ensure_network()
            self.ensure_image()
            self._start_runner()
            for svc in self.cfg["services"]:
                self._start_one(svc)
        except BaseException:
            self.stop_all()
            raise

    def _stop_one(self, name):
        try:
            cp = _run([docker_bin(), "rm", "-f", name], timeout=30)
            if cp.returncode:
                logger.log("system", "container cleanup: " + cp.stderr[-200:])
        except Exception as exc:
            logger.log("system", "container cleanup error: " + str(exc))

    def stop_all(self):
        self.cfg.pop("_docker_runner", None)
        for name, _cid in list(self.containers.values()):
            self._stop_one(name)
        self.containers.clear()
        if self.runner_created:
            self._stop_one(self.runner)
            self.runner_created = False
        if self.network_created:
            try:
                cp = _run([docker_bin(), "network", "rm", self.net], timeout=20)
                if cp.returncode:
                    logger.log("system", "network cleanup: " + cp.stderr[-200:])
            except Exception as exc:
                logger.log("system", "network cleanup error: " + str(exc))
            self.network_created = False
        if self.log_file:
            self.log_file.close()
            self.log_file = None

    def restart_all(self):
        self.stop_all()
        self.start_all()


def make_services(cfg, target_dir, log_path):
    """Backend factory honouring isolation.mode (host|docker|auto)."""
    mode = (cfg.get("isolation") or {}).get("mode", "host")
    if mode == "auto":
        mode = "docker" if docker_available() else "host"
        if mode == "host" and cfg.get("provider") == "ollama":
            raise RuntimeError("Docker required for real-model execution; no host fallback")
        logger.log("system", "isolation auto -> %s" % mode)
    if mode == "docker":
        if not docker_available():
            raise RuntimeError("isolation.mode=docker, но Docker недоступен "
                               "(CLI/daemon не найден). Установите Docker или "
                               "поставьте isolation.mode: host")
        return DockerServices(cfg, target_dir, log_path)
    if cfg.get("provider") == "ollama":
        raise RuntimeError("Docker required for real-model execution")
    return HostServices(cfg, target_dir, log_path)
