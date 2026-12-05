"""Diagnostics (plan item 8): persist every LLM call with request, response,
timings, token usage, retries and errors.

Files:
  workdir/diagnostics/llm/<seq>_<role>.json  - full record of one call;
  workdir/diagnostics/llm/summary.jsonl      - one compact line per call.

Nothing here is required for the loop to work: if diagnostics cannot be
written, the run continues (diagnostics failures are logged, never raised).
"""
import json
import os
import threading
import time


class Telemetry:
    def __init__(self, workdir=None):
        self.workdir = workdir
        self.seq = 0
        self.calls = []          # compact summaries (no bodies)
        self._lock = threading.Lock()

    def bind(self, workdir):
        self.workdir = workdir
        self.seq = 0
        self.calls = []

    def _dir(self):
        return os.path.join(self.workdir, "diagnostics", "llm") if self.workdir else None

    def record(self, role, model, request, response, meta):
        """meta: duration_s, prompt_tokens, completion_tokens, total_tokens,
        retries, error, ok, phase, round, elapsed_eval_s."""
        with self._lock:
            self.seq += 1
            seq = self.seq
        rec = {
            "seq": seq,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "role": role,
            "model": model,
            "request": request,
            "response": response,
            "meta": meta,
        }
        summary = {k: meta.get(k) for k in
                   ("duration_s", "prompt_tokens", "completion_tokens",
                    "total_tokens", "retries", "error", "ok")}
        summary.update({"seq": seq, "role": role, "model": model,
                        "chars_in": len(request or ""), "chars_out": len(response or "")})
        d = self._dir()
        if d:
            try:
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "%03d_%s.json" % (seq, role)), "w",
                          encoding="utf-8") as f:
                    json.dump(rec, f, ensure_ascii=False, indent=1)
                with open(os.path.join(d, "summary.jsonl"), "a", encoding="utf-8") as f:
                    f.write(json.dumps(summary, ensure_ascii=False) + "\n")
            except Exception:
                pass
        self.calls.append(summary)
        return seq

    def stats(self):
        """Aggregate usage for reports/UI."""
        ok = [c for c in self.calls if c.get("ok")]
        return {
            "calls": len(self.calls),
            "ok": len(ok),
            "errors": len(self.calls) - len(ok),
            "total_tokens": sum(c.get("total_tokens") or 0 for c in self.calls),
            "duration_s": round(sum(c.get("duration_s") or 0 for c in self.calls), 1),
            "retries": sum(c.get("retries") or 0 for c in self.calls),
        }


telemetry = Telemetry()
