"""Configuration loading (YAML with sane defaults)."""
import json
import os

DEFAULTS = {
    "profile": "lab",            # lab | miniapp (which target profile to run)
    "provider": "mock",          # mock | ollama
    "ollama_url": "http://127.0.0.1:11434",
    "target_dir": "target",      # repo-relative dir copied into workdir/target
    "base_logic": "BASE_LOGIC.md",  # inside target_dir; read by the architect
    "models": {
        "red": "qwen2.5-coder:14b",
        "blue": "qwen2.5-coder:14b",
        "architect": "qwen2.5-coder:7b",
    },
    "rounds": 3,
    "max_findings_per_round": 5,
    "max_patches_per_round": 4,
    "allow_llm_poc": False,      # never auto-execute LLM-written PoC code
    "architect_enabled": True,   # third role: reviews blue patches vs base logic
    "limits": {"file_max_chars": 9000, "llm_timeout_s": 420},
    "functional_test": "tests/functional.py",
    "functional_args": {"--api": "python_api", "--svc": "node_svc"},
    "check_args": {"--api": "python_api", "--svc": "node_svc"},
    "services": [
        {"name": "python-api", "cmd": ["python3", "python/app.py"], "port": 5050, "health": "/health"},
        {"name": "node-svc", "cmd": ["node", "node/service.js"], "port": 5051, "health": "/health"},
    ],
    "base_urls": {
        "python_api": "http://127.0.0.1:5050",
        "node_svc": "http://127.0.0.1:5051",
    },
}

PROFILE_LABELS = {
    "lab": "Лаборатория: Flask API + Node-сервис (12 seed-уязвимостей)",
    "miniapp": "Мини-приложение: книжный магазин (3 уязвимости, строгая бизнес-логика)",
}


def _merge(base, extra):
    out = dict(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


REPLACE_KEYS = ("functional_args", "check_args")


def load(path):
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    try:
        import yaml
        cfg = yaml.safe_load(raw) or {}
    except ImportError:
        cfg = json.loads(raw)  # fallback: keep config as JSON if PyYAML missing
    merged = _merge(DEFAULTS, cfg)
    # Explicit per-profile sections replace defaults instead of deep-merging,
    # so config-miniapp.yaml really drops --api/--svc in favour of --app.
    for k in REPLACE_KEYS:
        if k in cfg:
            merged[k] = cfg[k]
    return merged


def config_path(root, profile):
    """Config file that backs a UI profile."""
    if profile == "miniapp":
        return os.path.join(root, "config-miniapp.yaml")
    return os.path.join(root, "config.yaml")
