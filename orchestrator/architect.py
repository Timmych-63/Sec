"""ARCHITECT - the senior reviewer standing above the red and blue agents.

After blue applies patches and functional tests pass, the architect re-reads
the changed files against the documented BASE LOGIC of the application
(BASE_LOGIC.md in the target profile). Its verdict gates the round:
  approve  -> patches stay, re-verification runs;
  reject   -> patches are rolled back, violations are recorded.

The review works on unified diffs (what exactly blue changed) plus the full
base-logic contract, so it answers the question "do these edits still behave
like the application we documented?" - not just "do the tests pass?".
"""
import json
import os

from .agents import _tpl
from .llm import parse_json_object
from .logs import logger


def _base_logic_text(cfg, target_dir):
    rel = cfg.get("base_logic") or "BASE_LOGIC.md"
    path = os.path.join(target_dir, rel)
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def _diffs_block(diffs):
    parts = []
    for d in diffs:
        body = d.get("diff") or "(no textual diff)"
        parts.append("### PATCHED FILE: %s\n```diff\n%s\n```" % (d.get("file", "?"), body))
    return "\n\n".join(parts)


def _normalize(verdict):
    out = {
        "verdict": str(verdict.get("verdict", "")).strip().lower(),
        "notes": str(verdict.get("notes", ""))[:1200],
        "violations": [],
        "rules_checked": [str(r)[:40] for r in (verdict.get("rules_checked") or [])[:30]],
    }
    if out["verdict"] not in ("approve", "reject"):
        out["verdict"] = "reject" if verdict.get("violations") else "approve"
    for v in (verdict.get("violations") or [])[:10]:
        if not isinstance(v, dict):
            continue
        out["violations"].append({
            "rule": str(v.get("rule", ""))[:40],
            "file": str(v.get("file", ""))[:200],
            "problem": str(v.get("problem", ""))[:600],
            "severity": str(v.get("severity", "medium")).lower(),
        })
    if out["violations"] and out["verdict"] == "approve":
        out["verdict"] = "reject"
    return out


def review(cfg, client, findings, diffs, target_dir):
    """LLM architect review. Returns the normalized verdict dict."""
    base_logic = _base_logic_text(cfg, target_dir)
    if not base_logic:
        return {"verdict": "approve", "notes": "BASE_LOGIC.md отсутствует - проверка "
                "базовой логики пропущена (добавьте описание логики приложения).",
                "violations": [], "rules_checked": []}
    system = _tpl("architect_system.md")
    user = (
        _tpl("architect_user.md")
        .replace("{{BASE_LOGIC}}", base_logic[:12000])
        .replace("{{FINDINGS}}", json.dumps(findings, ensure_ascii=False, indent=1)[:8000])
        .replace("{{DIFFS}}", _diffs_block(diffs)[:16000])
    )
    logger.log("architect", "review: %d diff(s) against base logic" % len(diffs))
    raw = client.chat(cfg["models"]["architect"], system, user)
    logger.log("architect", "raw answer: %s" % raw[:1500])
    data = parse_json_object(raw)
    if not data:
        return {"verdict": "reject", "notes": "Архитектор вернул нечитаемый ответ; "
                "патчи откатены в соответствии с fail-closed политикой.",
                "violations": [{"rule": "-", "file": "-", "severity": "high",
                                "problem": "unparseable architect answer"}],
                "rules_checked": []}
    return _normalize(data)
