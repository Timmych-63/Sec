"""Experiment state: JSON file in the workdir + security-score helpers."""
import json
import os

WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1}


def load(workdir):
    path = os.path.join(workdir, "state.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {"rounds_done": 0, "rounds": [], "registry": {}, "regressions": []}


def save(workdir, state):
    path = os.path.join(workdir, "state.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def score(registry):
    """Weighted count of OPEN vulnerabilities. 0 = nothing confirmed open."""
    return sum(
        WEIGHTS.get(v.get("severity", "medium"), 4)
        for v in registry.values()
        if v.get("status") == "open"
    )


def open_count(registry):
    return sum(1 for v in registry.values() if v.get("status") == "open")
