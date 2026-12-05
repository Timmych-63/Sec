"""Configuration loading (YAML with sane defaults).

Sections:
  llm        - engine knobs: temperature, generation/context limits, timeouts,
               retries, strict JSON validation (plan item 2);
  isolation  - host | docker | auto execution of the target (plan item 1);
  patching   - blue patch policy: hunks vs whole-file, guard rails (item 5);
  context    - source-context budgeting for prompts (item 3);
  base_logic_test - independent business-logic suite (item 6).
"""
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
    "llm": {                     # plan item 2: engine control
        "temperature": 0.2,
        "max_tokens": 1024,      # Ollama num_predict (local 4096-token window)
        "num_ctx": 4096,         # context window (measured on RTX 5060 8 GB)
        "top_p": 0.9,
        "timeout_s": 420,
        "retries": 3,            # transport retries + JSON-fix retries
        "strict_json": True,     # validate schema; corrective retry on junk
    },
    "isolation": {               # plan item 1: where the target runs
        "mode": "host",          # host | docker | auto
        "image": "redblue-target:latest",
        "mem_limit": "512m",
        "cpus": 1.0,
        "pids_limit": 256,
        "no_external_network": True,   # dedicated bridge without masquerade
        "startup_timeout_s": 40,
    },
    "patching": {                # plan item 5: blue patch policy
        "mode": "auto",          # auto | hunks | whole_file
        "max_change_ratio": 0.6, # reject patches deleting >60% of a file
        "syntax_check": True,    # py_compile / node --check before accepting
    },
    "context": {                 # plan item 3: source-context budgeting
        "budget_chars": 7000,    # total source budget per LLM call (FILES block)
        "file_max_chars": 2500,  # per-file cap before symbol slicing
        "slice_context_lines": 6,
        # per-blob caps (4096-token window; measured with the base tokenizer):
        "known_json_chars": 1200,          # registry blob in the red prompt
        "findings_json_chars": 2200,      # findings blob in the blue prompt
        "architect_base_logic_chars": 3400,
        "architect_findings_chars": 1200,
        "architect_diffs_chars": 2600,
    },
    "functional_test": "tests/functional.py",
    "functional_args": {"--api": "python_api", "--svc": "node_svc"},
    "check_args": {"--api": "python_api", "--svc": "node_svc"},
    # docker-only override: the SSRF PoC needs an in-network URL for the fetch
    # target (published host URLs stay usable for every other check).
    "check_args_docker": {
        "--api": "python_api", "--svc": "node_svc",
        "--fetch-target": "python_api_in_net",
    },
    # plan item 6: independent business-logic suite, run after architect approval
    "base_logic_test": "tests/base_logic.py",
    "base_logic_args": {"--api": "python_api", "--svc": "node_svc"},
    "services": [
        {"name": "python-api", "cmd": ["python3", "python/app.py"], "port": 5050, "health": "/health"},
        {"name": "node-svc", "cmd": ["node", "node/service.js"], "port": 5051, "health": "/health"},
    ],
    "base_urls": {
        "python_api": "http://127.0.0.1:5050",
        "node_svc": "http://127.0.0.1:5051",
        "python_api_in_net": "http://redblue-python-api:5050",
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


REPLACE_KEYS = ("functional_args", "check_args", "check_args_docker", "base_logic_args")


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
