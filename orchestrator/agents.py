"""Red (attack) and Blue (fix) agents built on top of the LLM client."""
import json
import os

from .llm import parse_json_object
from .logs import logger

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_DIR = os.path.join(ROOT, "prompts")

CODE_EXTS = (".py", ".js", ".html", ".yaml", ".yml", ".json", ".md")
SKIP_DIRS = {".git", "__pycache__", "node_modules", "data", "logs"}


def _tpl(name):
    with open(os.path.join(PROMPT_DIR, name), encoding="utf-8") as f:
        return f.read()


def collect_files(target_dir, max_chars):
    files = {}
    for dp, dn, fn in os.walk(target_dir):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in sorted(fn):
            if not f.endswith(CODE_EXTS) or f.endswith(".db"):
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, target_dir).replace(os.sep, "/")
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            if len(text) > max_chars:
                text = text[:max_chars] + "\n... [TRUNCATED]"
            files[rel] = text
    return files


def _files_block(files):
    parts = []
    for rel, text in files.items():
        parts.append("### FILE: %s\n```\n%s\n```" % (rel, text))
    return "\n".join(parts)


def _normalize(finding, max_idx):
    f = {
        "id": str(finding.get("id", "")).strip().lower().replace(" ", "_")[:60],
        "title": str(finding.get("title", ""))[:200],
        "cwe": str(finding.get("cwe", ""))[:40],
        "severity": str(finding.get("severity", "medium")).lower(),
        "file": str(finding.get("file", "")).replace("\\", "/").lstrip("/"),
        "lines": str(finding.get("lines", ""))[:40],
        "description": str(finding.get("description", ""))[:1000],
        "exploit": str(finding.get("exploit", ""))[:1000],
        "confidence": str(finding.get("confidence", "medium")).lower(),
    }
    if f["severity"] not in ("critical", "high", "medium", "low"):
        f["severity"] = "medium"
    return f


def red(cfg, client, state, target_dir):
    """Returns a list of normalized findings (possibly empty)."""
    limits = cfg["limits"]
    files = collect_files(target_dir, limits["file_max_chars"])
    known = [
        {"id": k, "title": v.get("title", ""), "status": v.get("status"), "severity": v.get("severity")}
        for k, v in state["registry"].items()
    ]
    system = _tpl("red_system.md")
    user = (
        _tpl("red_user.md")
        .replace("{{FILES}}", _files_block(files))
        .replace("{{KNOWN}}", json.dumps(known, ensure_ascii=False, indent=1))
    )
    logger.log("red", "asking %s: %d file(s), %d chars of source"
               % (cfg["models"]["red"], len(files), len(user)))
    raw = client.chat(cfg["models"]["red"], system, user)
    logger.log("red", "raw answer: %s" % raw[:1500])
    data = parse_json_object(raw)
    out, seen = [], set()
    for item in (data.get("findings") or [])[: cfg["max_findings_per_round"]]:
        if not isinstance(item, dict):
            continue
        f = _normalize(item, cfg["max_findings_per_round"])
        if f["id"] and f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out


def blue(cfg, client, findings, target_dir):
    """Returns a list of whole-file patches: [{"file", "content"}]."""
    limits = cfg["limits"]
    all_files = collect_files(target_dir, limits["file_max_chars"])
    referenced = {f["file"] for f in findings if f.get("file")}
    picked = {rel: text for rel, text in all_files.items() if rel in referenced}
    if not picked:  # fallback: give the whole (small) target
        picked = all_files
    system = _tpl("blue_system.md")
    user = (
        _tpl("blue_user.md")
        .replace("{{FINDINGS}}", json.dumps(findings, ensure_ascii=False, indent=1))
        .replace("{{FILES}}", _files_block(picked))
    )
    logger.log("blue", "asking %s to fix %d finding(s)"
               % (cfg["models"]["blue"], len(findings)))
    raw = client.chat(cfg["models"]["blue"], system, user)
    logger.log("blue", "raw answer (head): %s" % raw[:800])
    data = parse_json_object(raw)
    patches = []
    for p in (data.get("patches") or [])[: cfg["max_patches_per_round"]]:
        if isinstance(p, dict) and p.get("file") and isinstance(p.get("content"), str):
            patches.append({"file": str(p["file"]).replace("\\", "/").lstrip("/"),
                            "content": p["content"]})
    return patches
