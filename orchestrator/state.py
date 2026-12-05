"""Experiment state: JSON file in the workdir + score/coverage helpers.

Plan item 9:
  score()      - weighted count of OPEN (confirmed) vulnerabilities only;
  max_score()  - the same weights over every registry entry (denominator);
  coverage()   - share of profile checks with a known verdict, so "no
                 findings" can be separated from "no confirmed vulns".
run_meta keeps the run-level bookkeeping (status, stop_reason, timings).
"""
import json
import os
import time

WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1}


def new_state():
    return {
        "rounds_done": 0,
        "rounds": [],
        "registry": {},
        "regressions": [],
        "checks_seen": [],
        "run_meta": {},
    }


def load(workdir):
    path = os.path.join(workdir, "state.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        state.setdefault("run_meta", {})
        state.setdefault("regressions", [])
        state.setdefault("registry", {})
        state.setdefault("rounds", [])
        state.setdefault("checks_seen", [])
        return state
    return new_state()


def save(workdir, state):
    path = os.path.join(workdir, "state.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)  # atomic: resume never reads a half-written file


def score(registry):
    """Weighted count of OPEN vulnerabilities. 0 = nothing confirmed open."""
    return sum(
        WEIGHTS.get(v.get("severity", "medium"), 4)
        for v in registry.values()
        if v.get("status") == "open"
    )


def max_score(registry):
    """Sum of weights over ALL registry entries (open + fixed)."""
    return sum(WEIGHTS.get(v.get("severity", "medium"), 4)
               for v in registry.values())


def open_count(registry):
    return sum(1 for v in registry.values() if v.get("status") == "open")


def coverage(registry, profile_checks, checks_seen=None):
    """Share of the profile's checks with a KNOWN verdict.

    Known means the check id is in the registry (confirmed/reopened) or was
    ever executed with a definitive result (already_fixed / open duplicate)
    - so a refuted hypothesis still counts as covered (plan item 9).
    """
    total = len(profile_checks)
    if not total:
        return 0.0, 0
    seen = set(registry) | set(checks_seen or [])
    known = sum(1 for c in profile_checks if c in seen)
    return known / total, known


def set_run_meta(state, **kw):
    meta = state.setdefault("run_meta", {})
    meta.update(kw)
    meta["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
