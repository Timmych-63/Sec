"""LLM clients and strict JSON discipline (plan item 2).

Only Ollama is supported for real runs; mock mode bypasses the LLM.

Engine controls honoured on every call:
  temperature, max_tokens (num_predict), num_ctx (context window), top_p,
  per-call timeout, transport retries, and STRICT JSON validation: the reply
  must parse and satisfy the role schema, otherwise the model gets a short
  corrective message and retries (fail-closed: agents treat garbage as empty).

Every call is recorded by telemetry (plan item 8).
"""
import json
import re
import time
import urllib.request

from .config import DEFAULTS
from .logs import logger
from .telemetry import telemetry

TRANSPORT_RETRIES = 3


class OllamaClient:
    def __init__(self, base_url=None, engine=None):
        self.base_url = base_url or DEFAULTS["ollama_url"]
        self.engine = dict(DEFAULTS["llm"])
        self.engine.update(engine or {})
        self.timeout = float(self.engine.get("timeout_s") or 420)

    # ------------------------------------------------------------- low level
    def chat_raw(self, model, system, user, role="?", phase=None, round_n=None):
        """One HTTP round-trip (with transport retries). Returns reply text."""
        opts = {
            "temperature": float(self.engine.get("temperature", 0.2)),
            "top_p": float(self.engine.get("top_p", 0.9)),
        }
        if self.engine.get("max_tokens"):
            opts["num_predict"] = int(self.engine["max_tokens"])
        if self.engine.get("num_ctx"):
            opts["num_ctx"] = int(self.engine["num_ctx"])
        payload = {
            "model": model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": opts,
        }
        req = urllib.request.Request(
            self.base_url.rstrip("/") + "/api/chat",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.time()
        last_err = None
        for attempt in range(max(1, TRANSPORT_RETRIES)):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                text = data.get("message", {}).get("content", "")
                meta = {
                    "ok": True, "error": None, "retries": attempt,
                    "duration_s": round(time.time() - t0, 2),
                    "prompt_tokens": data.get("prompt_eval_count"),
                    "completion_tokens": data.get("eval_count"),
                    "total_tokens": (data.get("prompt_eval_count") or 0)
                    + (data.get("eval_count") or 0),
                    "phase": phase, "round": round_n,
                }
                telemetry.record(role, model, user, text, meta)
                return text
            except Exception as e:  # transient Ollama hiccups
                last_err = e
                time.sleep(min(2.0, 0.5 * (attempt + 1)))
        telemetry.record(role, model, user, None, {
            "ok": False, "error": "%s: %s" % (type(last_err).__name__, last_err),
            "retries": TRANSPORT_RETRIES, "duration_s": round(time.time() - t0, 2),
            "phase": phase, "round": round_n,
        })
        raise RuntimeError("Ollama chat failed after retries: %s" % last_err)

    # ------------------------------------------------------------- validated
    def chat_json(self, model, system, user, schema, role="?", phase=None,
                  round_n=None):
        """chat_raw + strict JSON validation with corrective retries.

        schema: "red" | "blue" | "architect" (see validate_schema).
        Returns the parsed dict; raises ValueError when every attempt failed
        validation (callers fail closed).
        """
        retries_left = int(self.engine.get("retries", 3)) - 1
        cur_system, cur_user = system, user
        total_retries = 0
        for attempt in range(max(1, int(self.engine.get("retries", 3)))):
            text = self.chat_raw(model, cur_system, cur_user, role=role,
                                 phase=phase, round_n=round_n)
            data, err = parse_json_strict(text)
            if not err:
                err = validate_schema(data, schema)
            if not err:
                if total_retries:
                    logger.log(role, "JSON accepted after %d corrective retry(ies)"
                               % total_retries)
                return data
            total_retries += 1
            logger.log(role, "invalid %s JSON (attempt %d): %s; %s"
                       % (schema, attempt + 1, err,
                          "retrying with corrective prompt" if retries_left > 0
                          else "no retries left"))
            retries_left -= 1
            cur_user = (user + "\n\nYour previous reply was NOT valid JSON for this "
                        "schema. Problem: %s\nReply again with ONLY the JSON object, "
                        "no markdown fences, no prose." % err)
        raise ValueError("model %s failed %s JSON validation after retries: %s"
                         % (model, schema, err))


# --------------------------------------------------------------- JSON tools

def parse_json_strict(text):
    """Robustly extract the first JSON object. Returns (obj, error_or_None)."""
    if not text or not text.strip():
        return {}, "empty answer"
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj, None
        return {}, "top-level value is not an object"
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group(0))
            if isinstance(obj, dict):
                return obj, None
        except json.JSONDecodeError as e:
            return {}, "unparseable JSON (%s)" % str(e)[:120]
    return {}, "no JSON object found in the reply"


def parse_json_object(text):
    """Legacy helper: {} on any failure (kept for compatibility/tests)."""
    obj, _ = parse_json_strict(text)
    return obj


SEVERITIES = ("critical", "high", "medium", "low")


def _err_finding(i, why):
    return "findings[%d]: %s" % (i, why)


def _err_patch(i, why):
    return "patches[%d]: %s" % (i, why)


def validate_schema(data, schema):
    """Returns None when data satisfies the role schema, else an error string."""
    if schema == "red":
        f = data.get("findings")
        if f is None:
            return "missing key 'findings'"
        if not isinstance(f, list):
            return "'findings' must be a list"
        for i, item in enumerate(f):
            if not isinstance(item, dict):
                return _err_finding(i, "not an object")
            if not str(item.get("id", "")).strip():
                return _err_finding(i, "empty id")
            if str(item.get("severity", "")).lower() not in SEVERITIES:
                return _err_finding(i, "severity must be one of %s" % (SEVERITIES,))
        return None

    if schema == "blue":
        p = data.get("patches")
        if p is None:
            return "missing key 'patches'"
        if not isinstance(p, list):
            return "'patches' must be a list"
        for i, item in enumerate(p):
            if not isinstance(item, dict):
                return _err_patch(i, "not an object")
            if not str(item.get("file", "")).strip():
                return _err_patch(i, "empty file")
            has_content = isinstance(item.get("content"), str)
            hunks = item.get("hunks")
            has_hunks = isinstance(hunks, list) and len(hunks) > 0
            if not has_content and not has_hunks:
                return _err_patch(i, "needs either 'content' (string) or non-empty 'hunks'")
            if has_hunks:
                for j, h in enumerate(hunks):
                    if not isinstance(h, dict) or not str(h.get("search", "")):
                        return _err_patch(i, "hunks[%d] needs non-empty 'search'" % j)
        return None

    if schema == "architect":
        v = str(data.get("verdict", "")).strip().lower()
        if v not in ("approve", "reject"):
            return "verdict must be 'approve' or 'reject'"
        if not isinstance(data.get("violations", []), list):
            return "'violations' must be a list"
        if not isinstance(data.get("rules_checked", []), list):
            return "'rules_checked' must be a list"
        return None

    return "unknown schema %r" % schema


def make_client(cfg):
    provider = cfg.get("provider", "mock")
    if provider == "ollama":
        return OllamaClient(cfg["ollama_url"], cfg.get("llm") or {})
    return None  # mock mode: agents dispatch to mock_agents instead


def list_models(base_url=None, timeout_s=10):
    """Models installed in Ollama: [(name, size_bytes), ...] (GET /api/tags)."""
    base = (base_url or DEFAULTS["ollama_url"]).rstrip("/")
    req = urllib.request.Request(base + "/api/tags")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return [(m.get("name", ""), int(m.get("size", 0))) for m in data.get("models", [])]
