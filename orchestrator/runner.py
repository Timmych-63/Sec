"""Start/stop/restart the target services inside the workdir copy.

Service stdout/stderr is streamed line-by-line to the "target" log source,
so service output is visible live in the web UI (and in logs/target.log).

Backend selection lives in isolation.make_services (plan item 1): host
subprocesses (this module) or isolated Docker containers.

Windows compatibility (PowerShell 5.1 / Python 3.12):
  * `python3` / `python` in a service cmd is resolved to the interpreter that
    runs the orchestrator itself (sys.executable). On Windows the bare
    `python3` name usually hits the Microsoft Store stub, which never serves;
    inside the venv sys.executable is the right interpreter anyway.
  * processes are started without POSIX-only start_new_session; on Windows a
    new process group is used instead.
  * stop_all kills the whole process tree: POSIX keeps the process-group
    SIGTERM/SIGKILL dance, Windows uses `taskkill /F /T` (TerminateProcess
    would leave Flask/Node children alive and ports bound).
"""
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request

from .logs import logger

IS_WINDOWS = os.name == "nt"


def make_services(cfg, target_dir, log_path):
    """isolation-aware factory: host | docker | auto (see isolation.py)."""
    from .isolation import make_services as _factory
    return _factory(cfg, target_dir, log_path)


def _resolve_cmd(cmd):
    """Windows-safe argv: map bare python launchers to the running interpreter."""
    cmd = list(cmd)
    if IS_WINDOWS and cmd and os.path.basename(cmd[0]).lower() in ("python", "python3"):
        cmd[0] = sys.executable
    return cmd


class Services:
    def __init__(self, cfg, target_dir, log_path):
        self.cfg = cfg
        self.target_dir = target_dir
        self.log_path = log_path
        self.procs = {}

    def _wait_health(self, svc, timeout_s=25):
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

    def _stream(self, name, proc, log_file):
        for raw in iter(proc.stdout.readline, ""):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            try:
                log_file.write("[%s] %s: %s\n" % (time.strftime("%H:%M:%S"), name, line))
                log_file.flush()
            except Exception:
                pass
            logger.log("target", "%s: %s" % (name, line))

    def _start_one(self, svc):
        log = open(self.log_path, "a", encoding="utf-8")
        cmd = _resolve_cmd(svc["cmd"])
        kwargs = {}
        if IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(
            cmd,
            cwd=self.target_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            **kwargs,
        )
        self.procs[svc["name"]] = (proc, log)
        t = threading.Thread(
            target=self._stream, args=(svc["name"], proc, log), daemon=True)
        t.start()
        if not self._wait_health(svc):
            raise RuntimeError(
                "service %s did not become healthy on port %s" % (svc["name"], svc["port"])
            )

    def start_all(self):
        for svc in self.cfg["services"]:
            self._start_one(svc)

    def _kill_tree(self, proc):
        """Terminate the service and its children, cross-platform."""
        if IS_WINDOWS:
            # /T kills the tree (Flask/Node may spawn children), /F forces.
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               capture_output=True, timeout=10)
                return
            except Exception:
                pass
            for kill in (proc.terminate, proc.kill):
                try:
                    kill()
                    if proc.wait(timeout=5) is not None:
                        return
                except Exception:
                    continue
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass

    def stop_all(self):
        for name, (proc, log) in self.procs.items():
            self._kill_tree(proc)
            try:
                proc.wait(timeout=8)
            except Exception:
                if not IS_WINDOWS:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                else:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            try:
                log.close()
            except Exception:
                pass
        self.procs = {}

    def restart_all(self):
        self.stop_all()
        time.sleep(1.0)
        self.start_all()
