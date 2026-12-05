"""ARCHITECT - the senior reviewer standing above the red and blue agents.

Order changed per plan item 6: the review happens BEFORE the patched code is
executed. After blue's hunks are applied to the workdir copy, the architect
reads the diffs against the documented BASE LOGIC and only on `approve` does
the orchestrator restart the services and run the test suites:
  reject -> rollback (the changed code never runs);
  approve -> functional tests + independent base-logic tests -> re-verify.

The review works on unified diffs (what exactly blue changed) plus the full
base-logic contract, so it answers "do these edits still behave like the
application we documented?" - not just "do the tests pass?".
"""
import json
import os

from .agents import _tpl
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


def review(cfg, client, findings, diffs, target_dir, round_n=None):
    """LLM architect review. Returns the normalized verdict dict."""
    base_logic = _base_logic_text(cfg, target_dir)
    if not base_logic:
        return {"verdict": "approve", "notes": "BASE_LOGIC.md отсутствует - проверка "
                "базовой логики пропущена (добавьте описание логики приложения).",
                "violations": [], "rules_checked": []}
    ctx = cfg.get("context") or {}
    # Caps scale with the configured window: with num_ctx=4096/max_tokens=1024
    # the whole prompt must stay within ~2900 tokens (~11000 chars). The old
    # hardcoded 12000/8000/16000 caps assumed a 16384-token window.
    cap_base = ctx.get("architect_base_logic_chars") or 12000
    cap_findings = ctx.get("architect_findings_chars") or 8000
    cap_diffs = ctx.get("architect_diffs_chars") or 16000
    system = _tpl("architect_system.md")
    user = (
        _tpl("architect_user.md")
        .replace("{{BASE_LOGIC}}", base_logic[:cap_base])
        .replace("{{FINDINGS}}", json.dumps(findings, ensure_ascii=False, indent=1)[:cap_findings])
        .replace("{{DIFFS}}", _diffs_block(diffs)[:cap_diffs])
    )
    logger.log("architect", "review: %d diff(s) against base logic (до запуска кода)" % len(diffs))
    data = client.chat_json(cfg["models"]["architect"], system, user,
                            schema="architect", role="architect",
                            phase="architect", round_n=round_n)
    return _normalize(data)
