"""Start/stop/restart the target services inside the workdir copy.

Service stdout/stderr is streamed line-by-line to the "target" log source,
so service output is visible live in the web UI (and in logs/target.log).

Backend selection lives in isolation.make_services (plan item 1): host
subprocesses (this module) or isolated Docker containers.
"""
import os
import signal
import subprocess
import threading
import time
import urllib.request

from .logs import logger


def make_services(cfg, target_dir, log_path):
    """isolation-aware factory: host | docker | auto (see isolation.py)."""
    from .isolation import make_services as _factory
    return _factory(cfg, target_dir, log_path)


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
            line = raw.rstrip("\n")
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
        proc = subprocess.Popen(
            svc["cmd"],
            cwd=self.target_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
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

    def stop_all(self):
        for name, (proc, log) in self.procs.items():
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except Exception:
                pass
            try:
                proc.wait(timeout=8)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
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
