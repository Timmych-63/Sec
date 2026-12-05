"""Execution isolation for the target services (plan item 1).

Two backends with the same interface as runner.Services:
  HostServices    - plain subprocesses inside the workdir copy (default);
  DockerServices  - every target service runs in its own container:
      * dedicated bridge network created WITHOUT ip-masquerade, so containers
        have no route to the internet (container<->container on that bridge
        still works, which the cross-service PoC needs);
      * ports published to 127.0.0.1 only;
      * --cap-drop ALL, no-new-privileges, memory/cpu/pids limits;
      * the workdir copy is bind-mounted read-write at /app (the orchestrator
        patches files on the host; containers see the patched code).
    mode "auto" uses docker when the CLI+daemon are available, else host.

Windows / Docker Desktop compatibility:
  * the CLI is discovered not only via PATH but also in the default Docker
    Desktop install locations (`%ProgramFiles%\\Docker\\Docker\\resources\\bin`);
  * bind-mount host paths are normalized to forward slashes
    (`C:/Users/...:/app`), which the Docker Desktop CLI parses reliably both
    from PowerShell and from Python subprocess list arguments.

Residual risk (documented in README): a container can still reach host ports
that accept connections from the docker bridge; full sandboxing needs
rootless docker / gVisor / firejail.
"""
import os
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


class _Health:
    @staticmethod
    def wait(svc, timeout_s=40):
        url = "http://127.0.0.1:%d%s" % (svc["port"], svc.get("health", "/health"))
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2) as r:
                    if r.status == 200:
                        return True
            except Exception:
                pass
            time.sleep(0.4)
        return False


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
        self.net = "redblue-net"
        self.prefix = "redblue-%d" % os.getpid()
        self.containers = {}   # name -> container_id
        self.log_file = None
        self.mode = "docker"

    # ----------------------------------------------------------- preparation
    def _ensure_network(self):
        cp = _run([docker_bin(), "network", "inspect", self.net], timeout=15)
        if cp.returncode == 0:
            return
        opts = [docker_bin(), "network", "create", "--driver", "bridge"]
        if self.iso.get("no_external_network", True):
            opts += ["-o", "com.docker.network.bridge.enable_ip_masquerade=false"]
        opts += [self.net]
        cp = _run(opts, timeout=30)
        if cp.returncode != 0:
            raise RuntimeError("docker network create failed: %s"
                               % (cp.stderr or cp.stdout).strip()[-200:])
        logger.log("system", "docker network %s created (no masquerade: %s)" % (
            self.net, self.iso.get("no_external_network", True)))

    def ensure_image(self):
        cp = _run([docker_bin(), "image", "inspect", self.image], timeout=15)
        if cp.returncode == 0:
            return
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        df = os.path.join(root, "docker", "target.Dockerfile")
        logger.log("system", "building target image %s (once)…" % self.image)
        cp = subprocess.run([docker_bin(), "build", "-f", df, "-t", self.image, root],
                            capture_output=True, text=True, timeout=900)
        if cp.returncode != 0:
            raise RuntimeError("docker build failed: %s"
                               % (cp.stderr or cp.stdout).strip()[-400:])

    # ------------------------------------------------------------- lifecycle
    def _stream(self, name, proc):
        for raw in iter(proc.stdout.readline, ""):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            try:
                self.log_file.write("[%s] %s: %s\n"
                                    % (time.strftime("%H:%M:%S"), name, line))
                self.log_file.flush()
            except Exception:
                pass
            logger.log("target", "%s: %s" % (name, line))

    def _start_one(self, svc):
        name = "%s-%s" % (self.prefix, svc["name"])
        args = [
            docker_bin(), "run", "-d", "--rm",
            "--name", name,
            "--network", self.net,
            "--publish", "127.0.0.1:%d:%d" % (svc["port"], svc["port"]),
            "--memory", str(self.iso.get("mem_limit", "512m")),
            "--cpus", str(self.iso.get("cpus", 1.0)),
            "--pids-limit", str(self.iso.get("pids_limit", 256)),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "-v", "%s:/app" % _host_bind_path(self.target_dir),
            "-w", "/app",
            self.image,
        ] + list(svc["cmd"])
        cp = _run(args, timeout=60)
        if cp.returncode != 0:
            raise RuntimeError("docker run %s failed: %s"
                               % (svc["name"], (cp.stderr or cp.stdout).strip()[-300:]))
        cid = cp.stdout.strip()
        self.containers[svc["name"]] = (name, cid)
        lp = subprocess.Popen([docker_bin(), "logs", "-f", name],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, bufsize=1)
        threading.Thread(target=self._stream, args=(svc["name"], lp), daemon=True).start()
        if not _Health.wait(svc, self.iso.get("startup_timeout_s", 40)):
            raise RuntimeError("service %s did not become healthy on port %s "
                               "(isolation: docker)" % (svc["name"], svc["port"]))
        logger.log("system", "container %s up (isolated: no-egress net, cap-drop ALL)" % name)

    def start_all(self):
        self.log_file = open(self.log_path, "a", encoding="utf-8")
        self._ensure_network()
        self.ensure_image()
        for svc in self.cfg["services"]:
            self._start_one(svc)

    def _stop_one(self, name):
        try:
            _run([docker_bin(), "rm", "-f", name], timeout=30)
        except Exception:
            pass

    def stop_all(self):
        for svc_name, (name, _cid) in list(self.containers.items()):
            self._stop_one(name)
        self.containers = {}
        if self.log_file:
            try:
                self.log_file.close()
            except Exception:
                pass
            self.log_file = None

    def restart_all(self):
        self.stop_all()
        time.sleep(1.5)
        self.start_all()


def make_services(cfg, target_dir, log_path):
    """Backend factory honouring isolation.mode (host|docker|auto)."""
    mode = (cfg.get("isolation") or {}).get("mode", "host")
    if mode == "auto":
        mode = "docker" if docker_available() else "host"
        logger.log("system", "isolation auto -> %s" % mode)
    if mode == "docker":
        if not docker_available():
            raise RuntimeError("isolation.mode=docker, но Docker недоступен "
                               "(CLI/daemon не найден). Установите Docker или "
                               "поставьте isolation.mode: host")
        return DockerServices(cfg, target_dir, log_path)
    return HostServices(cfg, target_dir, log_path)
