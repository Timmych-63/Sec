"""LLM clients. Only Ollama is supported for real runs; mock mode bypasses LLM."""
import json
import re
import urllib.request

from .config import DEFAULTS


class OllamaClient:
    def __init__(self, base_url=None, timeout_s=None):
        self.base_url = base_url or DEFAULTS["ollama_url"]
        self.timeout = timeout_s or DEFAULTS["limits"]["llm_timeout_s"]

    def chat(self, model, system, user):
        """Returns the assistant message text (raises on transport errors)."""
        payload = {
            "model": model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": {"temperature": 0.2},
        }
        req = urllib.request.Request(
            self.base_url.rstrip("/") + "/api/chat",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        last_err = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                return data["message"]["content"]
            except Exception as e:  # transient Ollama hiccups
                last_err = e
        raise RuntimeError("Ollama chat failed after retries: %s" % last_err)


def parse_json_object(text):
    """Robustly extract the first JSON object from a model answer."""
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            return {}
    return {}


def make_client(cfg):
    provider = cfg.get("provider", "mock")
    if provider == "ollama":
        return OllamaClient(cfg["ollama_url"], cfg["limits"]["llm_timeout_s"])
    return None  # mock mode: agents dispatch to mock_agents instead


def list_models(base_url=None, timeout_s=10):
    """Models installed in Ollama: [(name, size_bytes), ...] (GET /api/tags)."""
    base = (base_url or DEFAULTS["ollama_url"]).rstrip("/")
    req = urllib.request.Request(base + "/api/tags")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return [(m.get("name", ""), int(m.get("size", 0))) for m in data.get("models", [])]
