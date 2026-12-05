"""Red (attack) and Blue (fix) agents built on top of the LLM client.

Source context comes from the project index (plan item 3): files are ranked
and packed into the prompt budget; big files are symbol-sliced instead of
truncated mid-line. Replies go through strict JSON validation (plan item 2).
"""
import json
import os

from .codeindex import files_block
from .logs import logger

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_DIR = os.path.join(ROOT, "prompts")


def _tpl(name):
    with open(os.path.join(PROMPT_DIR, name), encoding="utf-8") as f:
        return f.read()


def _fit_json(obj, cap_chars):
    """Serialize a JSON blob for a prompt within a character cap.

    Too-long lists lose trailing items entirely instead of being cut
    mid-structure, so the model always sees well-formed JSON.
    """
    text = json.dumps(obj, ensure_ascii=False, indent=1)
    if isinstance(obj, list):
        while len(text) > cap_chars and len(obj) > 1:
            obj = obj[:-1]
            text = json.dumps(obj, ensure_ascii=False, indent=1)
        if len(text) > cap_chars:
            text = text[:cap_chars]
        return text
    return text[:cap_chars]


def _normalize(finding):
    f = {
        "id": str(finding.get("id", "")).strip().lower().replace(" ", "_")[:60],
        "title": str(finding.get("title", ""))[:200],
        "cwe": str(finding.get("cwe", ""))[:40],
        "severity": str(finding.get("severity", "medium")).lower(),
        "file": str(finding.get("file", "")).replace("\\", "/").lstrip("/"),
        "lines": str(finding.get("lines", ""))[:40],
        "description": str(finding.get("description", ""))[:600],
        "exploit": str(finding.get("exploit", ""))[:600],
        "confidence": str(finding.get("confidence", "medium")).lower(),
    }
    if f["severity"] not in ("critical", "high", "medium", "low"):
        f["severity"] = "medium"
    return f


def red(cfg, client, state, target_dir, round_n=None):
    """Returns a list of normalized findings (possibly empty)."""
    ctx = cfg.get("context") or {}
    referenced = {v.get("file") for v in state["registry"].values() if v.get("file")}
    block, stats, _index = files_block(
        target_dir,
        budget_chars=ctx.get("budget_chars"),
        file_max_chars=ctx.get("file_max_chars"),
        referenced=referenced or None,
    )
    logger.log("red", "context: %d/%d file(s) packed, %d chars (sliced %d, skipped %d)"
               % (stats["files_in"], stats.get("files_total", stats["files_in"]),
                  stats["chars"], stats["sliced"], stats["skipped"]))
    known = [
        {"id": k, "title": v.get("title", ""), "status": v.get("status"),
         "severity": v.get("severity")}
        for k, v in state["registry"].items()
    ]
    system = _tpl("red_system.md")
    known_cap = ctx.get("known_json_chars") or 1200
    user = (
        _tpl("red_user.md")
        .replace("{{FILES}}", block)
        .replace("{{KNOWN}}", _fit_json(known, known_cap))
    )
    logger.log("red", "asking %s" % cfg["models"]["red"])
    data = client.chat_json(cfg["models"]["red"], system, user, schema="red",
                            role="red", phase="red", round_n=round_n)
    out, seen = [], set()
    for item in (data.get("findings") or [])[: cfg["max_findings_per_round"]]:
        if not isinstance(item, dict):
            continue
        f = _normalize(item)
        if f["id"] and f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out


def _normalize_patch(p):
    """Accept both hunk patches and whole-file content (auto mode)."""
    file = str(p.get("file", "")).replace("\\", "/").lstrip("/")
    out = {"file": file}
    hunks = p.get("hunks")
    if isinstance(hunks, list) and hunks:
        clean = []
        for h in hunks[:40]:
            if not isinstance(h, dict):
                continue
            search = str(h.get("search", ""))
            replace = str(h.get("replace", ""))
            if search:
                clean.append({"search": search, "replace": replace})
        if clean:
            out["hunks"] = clean
            return out
    content = p.get("content")
    if isinstance(content, str) and content:
        out["content"] = content
        return out
    return None


def blue(cfg, client, findings, target_dir, round_n=None):
    """Returns a list of patches: [{"file", "hunks"| "content"}]."""
    ctx = cfg.get("context") or {}
    referenced = {f["file"] for f in findings if f.get("file")}
    block, stats, _index = files_block(
        target_dir,
        budget_chars=ctx.get("budget_chars"),
        file_max_chars=ctx.get("file_max_chars"),
        referenced=referenced or None,
        findings=findings,
    )
    logger.log("blue", "context: %d file(s) packed, %d chars (sliced %d)"
               % (stats["files_in"], stats["chars"], stats["sliced"]))
    findings_cap = ctx.get("findings_json_chars") or 2200
    system = _tpl("blue_system.md")
    user = (
        _tpl("blue_user.md")
        .replace("{{FINDINGS}}", _fit_json(findings, findings_cap))
        .replace("{{FILES}}", block)
    )
    logger.log("blue", "asking %s to fix %d finding(s)"
               % (cfg["models"]["blue"], len(findings)))
    data = client.chat_json(cfg["models"]["blue"], system, user, schema="blue",
                            role="blue", phase="blue", round_n=round_n)
    patches = []
    for p in (data.get("patches") or [])[: cfg["max_patches_per_round"]]:
        if isinstance(p, dict):
            np = _normalize_patch(p)
            if np:
                patches.append(np)
    return patches
