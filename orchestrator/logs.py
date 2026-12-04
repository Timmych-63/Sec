"""Unified logging for every part of the experiment.

Each line goes to:
  1. workdir/logs/orchestrator.log  - merged stream (source tag + timestamp);
  2. workdir/logs/<source>.log      - per-source file (red, blue, architect,
     verify, tests, target, ...);
  3. the in-memory ring buffer - replayed by the web UI;
  4. the event bus - live streaming to all UI subscribers.
"""
import os
import threading
import time

from .events import bus

MAX_RING = 6000
SOURCES = ("orchestrator", "red", "blue", "architect", "verify", "tests", "target", "system")


class Logger:
    def __init__(self, workdir=None, echo=False):
        self.workdir = workdir
        self.echo = echo
        self.ring = []
        self.rid = 0
        self._lock = threading.Lock()
        self._files = {}

    def bind(self, workdir):
        """Point file sinks at a (new) workdir; called at run start."""
        self.close()
        self.workdir = workdir

    def set_echo(self, on):
        self.echo = bool(on)

    def _sink(self, source):
        if not self.workdir:
            return None
        f = self._files.get(source)
        if f is None:
            path = os.path.join(self.workdir, "logs", "%s.log" % source)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            f = open(path, "a", encoding="utf-8")
            self._files[source] = f
        return f

    def log(self, source, msg):
        text = str(msg).rstrip("\n")
        stamp = time.strftime("%H:%M:%S")
        with self._lock:
            self.rid += 1
            entry = {"id": self.rid, "ts": stamp, "source": source, "line": text}
            self.ring.append(entry)
            del self.ring[:-MAX_RING]
        line = "[%s] %-11s %s" % (stamp, source, text)
        sinks = []
        merged = self._sink("orchestrator")
        if source == "orchestrator":
            sinks.append(merged)          # single write for the merged source
        else:
            sinks.extend([merged, self._sink(source)])
        for f in sinks:
            if f:
                try:
                    f.write(line + "\n")
                    f.flush()
                except Exception:
                    pass
        if self.echo:
            try:
                print(line, flush=True)
            except Exception:
                pass
        bus.publish("log", source=source, line=text, ts=stamp, log_id=entry["id"])

    def tail(self, after=0, source=None, limit=2000):
        with self._lock:
            items = list(self.ring)
        if source:
            items = [e for e in items if e["source"] == source]
        items = [e for e in items if e["id"] > after]
        return items[-limit:]

    def close(self):
        for f in self._files.values():
            try:
                f.close()
            except Exception:
                pass
        self._files = {}


logger = Logger()
