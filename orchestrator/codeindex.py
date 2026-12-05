"""Project source indexing and budgeted prompt packing (plan item 3).

Instead of truncating every file to a fixed character count, we:
  1. scan the target once: files, sizes, languages, function/class symbols,
     risk-pattern score, entry-point flag;
  2. rank files by relevance (referenced by findings/registry, entry points,
     risk score, size);
  3. pack the prompt within a character budget: small files go whole, big
     files are sliced around relevant symbols with explicit
     "[... N lines skipped ...]" markers - the model always sees valid code,
     never a mid-expression cut.

Everything is dependency-free (regex over py/js), fast, and deterministic.
"""
import os
import re

CODE_EXTS = (".py", ".js", ".html", ".yaml", ".yml", ".json", ".md", ".txt", ".css")
SKIP_DIRS = {".git", "__pycache__", "node_modules", "logs", ".venv", "venv"}
SKIP_FILES = {".db"}

ENTRY_NAMES = {"app.py", "main.py", "server.py", "wsgi.py", "manage.py",
               "service.js", "index.js", "server.js", "app.js", "main.js"}

# (pattern, weight) - indicative of security-relevant code, used only for
# ranking fragments, never as a verdict.
RISK_PATTERNS = [
    (r"execute\s*\(", 2), (r"SELECT|INSERT|UPDATE|DELETE\s", 2),
    (r"os\.system|subprocess|child_process|exec\(|execSync", 5),
    (r"eval\(|new\s+Function|pickle|marshal|yaml\.load\(", 5),
    (r"render_template_string|Template\(|jinja", 4),
    (r"md5|sha1\b", 2), (r"secret|password|token|apikey|api_key", 2),
    (r"send_file|open\s*\(|readFileSync|fs\.", 3),
    (r"urllib|requests\.|fetch\(|http\.get|axios", 3),
    (r"__proto__|Object\.assign|merge|deepmerge", 3),
    (r"@app\.route|@bp\.route|router\.(get|post|use)|app\.(get|post)", 2),
    (r"jsonify|json\.dumps|res\.(json|send)|writeHead", 1),
]

SYMBOL_RE = {
    ".py": re.compile(r"^\s*(?:async\s+)?def\s+(\w+)|^\s*class\s+(\w+)", re.M),
    ".js": re.compile(
        r"^\s*(?:async\s+)?function\s+(\w+)|^\s*class\s+(\w+)"
        r"|^\s*(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(", re.M),
}


def _lang(path):
    return os.path.splitext(path)[1].lower()


def scan(target_dir):
    """Index the target. Returns {"files": [...]} sorted by path."""
    files = []
    for dp, dn, fn in os.walk(target_dir):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in sorted(fn):
            if f.endswith(".db") or _lang(f) not in CODE_EXTS:
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, target_dir).replace(os.sep, "/")
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            lines = text.splitlines()
            sym = []
            ext = _lang(f)
            rx = SYMBOL_RE.get(ext)
            if rx:
                for m in rx.finditer(text):
                    name = m.group(1) or m.group(2) or m.group(3)
                    if name:
                        line = text.count("\n", 0, m.start()) + 1
                        sym.append((line, name))
            risk = 0
            for pat, w in RISK_PATTERNS:
                n = len(re.findall(pat, text))
                if n:
                    risk += w * min(n, 5)
            files.append({
                "path": rel,
                "lang": "python" if ext == ".py" else ("js" if ext == ".js" else ext[1:]),
                "chars": len(text),
                "lines": len(lines),
                "symbols": sym,
                "risk": risk,
                "entry": os.path.basename(f) in ENTRY_NAMES,
                "path_text": text,
            })
    files.sort(key=lambda x: x["path"])
    return {"files": files}


def index_line(index):
    """One-line-per-file overview for prompts (the 'map' of the project)."""
    parts = ["path | lang | lines | symbols"]
    for f in index["files"]:
        syms = ", ".join(name for _, name in f["symbols"][:8])
        parts.append("%s | %s | %d | %s" % (f["path"], f["lang"], f["lines"],
                                            syms or "-"))
    return "\n".join(parts)


def _rank_files(index, referenced=None):
    """Order files by relevance (most relevant first)."""
    referenced = set(referenced or [])

    def key(f):
        return (
            0 if f["path"] in referenced else
            1 if f["entry"] else
            2 if f["risk"] > 0 else 3,
        )

    return sorted(index["files"], key=lambda f: (key(f), -f["risk"], -f["lines"],
                                                 f["path"]))


def _focus_lines(f, findings_for_file):
    """Line numbers worth slicing around: finding anchors + symbol starts."""
    focus = set()
    for fl in findings_for_file or []:
        m = re.findall(r"\d+", str(fl))
        for x in m:
            focus.add(int(x))
    focus.update(line for line, _ in f["symbols"])
    if not focus and f["risk"]:
        # no symbols? slice the riskiest area: first lines matching patterns
        for pat, _w in RISK_PATTERNS:
            for m in re.finditer(pat, f["path_text"]):
                focus.add(f["path_text"].count("\n", 0, m.start()) + 1)
                if len(focus) > 12:
                    break
            if len(focus) > 12:
                break
    return sorted(focus)


MAX_FOCUS = 24


def _slice(text_lines, focus, ctx_lines, max_chars):
    """Symbol-aware slices around focus lines, always within max_chars."""
    if not focus:
        focus = [1]
    focus = focus[:MAX_FOCUS]
    spans = []
    for ln in focus:
        a = max(1, ln - ctx_lines)
        b = min(len(text_lines), ln + ctx_lines)
        if spans and a <= spans[-1][1] + 2:
            spans[-1] = (spans[-1][0], max(spans[-1][1], b))
        else:
            spans.append((a, b))
    out, prev, total = [], 0, 0
    for a, b in spans:
        if a > prev + 1:
            marker = "... [%d lines skipped] ..." % (a - prev - 1)
            if total + len(marker) > max_chars:
                break
            out.append(marker)
            total += len(marker)
        budget_left = max_chars - total
        chunk_lines = text_lines[a - 1:b]
        chunk = "\n".join(chunk_lines)
        if total + len(chunk) > max_chars:
            # keep as many whole lines as the budget allows, then stop
            kept, acc = [], 0
            for ln_text in chunk_lines:
                if acc + len(ln_text) + 1 > budget_left - 40:
                    break
                kept.append(ln_text)
                acc += len(ln_text) + 1
            if not kept:
                break
            out.append("\n".join(kept))
            total += acc
            out.append("... [truncated by budget] ...")
            prev = a - 1 + len(kept)
            break
        out.append(chunk)
        total += len(chunk)
        prev = b
    if prev < len(text_lines) and total + 40 <= max_chars:
        out.append("... [%d lines skipped (tail)] ..." % (len(text_lines) - prev))
    return "\n".join(out), total


def render_files(index, rel_whitelist, budget_chars, file_max_chars,
                 ctx_lines=6, findings=None):
    """Build the ### FILE block within the char budget.

    findings: list of normalized findings (dicts with file/lines) used to
    focus slices. Returns (block_text, stats_dict).
    """
    by_path = {f["path"]: f for f in index["files"]}
    findings_by_file = {}
    for f in findings or []:
        rel = str(f.get("file", "")).replace("\\", "/").lstrip("/")
        if rel:
            findings_by_file.setdefault(rel, []).append(f.get("lines", ""))
    ordered = [p for p in _rank_files(index, rel_whitelist) if p["path"] in by_path]
    if rel_whitelist:
        # referenced files first, keep ranking for the rest
        head = [p for p in ordered if p["path"] in rel_whitelist]
        tail = [p for p in ordered if p["path"] not in rel_whitelist]
        ordered = head + tail

    parts, used, whole, sliced, skipped = [], 0, 0, 0, 0
    for f in ordered:
        rel = f["path"]
        remaining = budget_chars - used
        if remaining < 400:
            skipped += 1
            continue
        text = f["path_text"]
        if len(text) <= min(file_max_chars, remaining):
            body, spent = text, len(text)
            kind = "whole"
        else:
            focus = _focus_lines(f, findings_by_file.get(rel))
            body, spent = _slice(text.splitlines(), focus, ctx_lines,
                                 min(file_max_chars, remaining))
            kind = "sliced"
        if spent > remaining or not body.strip():
            skipped += 1
            continue
        parts.append("### FILE: %s (%d lines)\n```%s\n%s\n```"
                     % (rel, f["lines"], f["lang"], body))
        used += spent
        if kind == "whole":
            whole += 1
        else:
            sliced += 1
    block = "\n\n".join(parts)
    stats = {"files_in": whole + sliced, "whole": whole, "sliced": sliced,
             "skipped": skipped, "chars": used, "budget": budget_chars}
    return block, stats


def files_block(target_dir, budget_chars=None, file_max_chars=None,
                referenced=None, findings=None, ctx_lines=6):
    """Convenience wrapper: scan + render in one call."""
    from .config import DEFAULTS
    ctx = DEFAULTS["context"]
    index = scan(target_dir)
    block, stats = render_files(index, referenced,
                                budget_chars or ctx["budget_chars"],
                                file_max_chars or ctx["file_max_chars"],
                                ctx_lines or ctx["slice_context_lines"],
                                findings)
    stats["files_total"] = len(index["files"])
    return block, stats, index
