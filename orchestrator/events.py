"""In-process event bus and run-control flags.

CLI and the web UI share the same singletons:
  events.bus      - publishes live events (phases, logs, findings, verdicts);
  events.control  - cooperative stop flag checked between phases;
  events.StopRun  - raised when a stop was requested.
"""
import queue
import threading
import time


class Bus:
    """Fan-out pub/sub. Every subscriber gets its own Queue of events."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subs = []
        self.seq = 0

    def subscribe(self):
        q = queue.Queue()
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, etype, **data):
        with self._lock:
            self.seq += 1
            evt = {"seq": self.seq, "type": etype, "ts": time.time()}
            evt.update(data)
            subs = list(self._subs)
        for q in subs:
            q.put(evt)
        return evt


bus = Bus()


class Control:
    def __init__(self):
        self.stop = False
        self._lock = threading.Lock()

    def request_stop(self):
        with self._lock:
            self.stop = True

    @property
    def stop_requested(self):
        with self._lock:
            return self.stop

    def reset(self):
        with self._lock:
            self.stop = False


control = Control()


class StopRun(Exception):
    pass


def check_stop():
    if control.stop_requested:
        raise StopRun()
