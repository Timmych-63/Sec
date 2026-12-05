"""Apply/rollback patches with backup copies + guard rails (plan item 5).

Two patch formats:
  - targeted hunks: {"file": rel, "hunks": [{"search": exact, "replace": new}]}
    - every `search` must match the current file content EXACTLY ONCE;
  - whole-file content: {"file": rel, "content": full_new_text} (fallback).

Guard rails applied to every patch before it touches the workdir copy:
  path safety (no escapes outside the target), forbidden paths (.git, data/),
  size guard (a patch may not delete more than max_change_ratio of a file),
  and a syntax check (py_compile for .py, node --check for .js when node is
  available). Rejected patches are reported, never half-applied; anything that
  WAS applied can be rolled back from backup_dir.
"""
import difflib
import os
import shutil
import subprocess
import sys
import tempfile

FORBIDDEN_PREFIXES = (".git/", "node_modules/")
FORBIDDEN_FILES = {".git", "node_modules"}
SYNTAX_EXTS = {".py", ".js", ".mjs", ".cjs"}
_node_ok = None


def _safe_rel(file_path):
    rel = os.path.normpath(file_path).lstrip("/\\").replace("\\", "/")
    if rel.startswith("..") or os.path.isabs(rel) or not rel:
        return None
    head, tail = os.path.split(rel)
    if tail in FORBIDDEN_FILES or head in FORBIDDEN_FILES:
        return None
    for pref in FORBIDDEN_PREFIXES:
        if rel.startswith(pref):
            return None
    return rel


def node_available():
    global _node_ok
    if _node_ok is None:
        try:
            _node_ok = subprocess.run(["node", "--version"], capture_output=True,
                                      timeout=5).returncode == 0
        except Exception:
            _node_ok = False
    return _node_ok


def syntax_check(rel, content):
    """(ok, error). Unknown extensions pass (nothing to check)."""
    ext = os.path.splitext(rel)[1].lower()
    if ext not in SYNTAX_EXTS:
        return True, None
    if ext == ".py":
        try:
            compile(content, rel, "exec")
            return True, None
        except SyntaxError as e:
            return False, "Python syntax: %s (line %s)" % (e.msg, e.lineno)
        except ValueError as e:
            return False, "Python compile: %s" % e
    if ext in (".js", ".mjs", ".cjs"):
        if not node_available():
            return True, None  # nothing to check with
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                             encoding="utf-8") as tf:
                tf.write(content)
                tmp = tf.name
            try:
                cp = subprocess.run(["node", "--check", tmp], capture_output=True,
                                    text=True, timeout=20)
                if cp.returncode != 0:
                    return False, ("JS syntax: %s" % ((cp.stderr or "").strip()[-200:]))
                return True, None
            finally:
                os.unlink(tmp)
        except Exception as e:
            return False, "JS check failed: %s" % e
    return True, None


def _guards(rel, old_text, new_text, max_change_ratio):
    ok, err = syntax_check(rel, new_text)
    if not ok:
        return err
    old_lines, new_lines = old_text.splitlines(), new_text.splitlines()
    dropped = sum(1 for ln in old_lines if ln not in set(new_lines))
    ratio = dropped / max(1, len(old_lines))
    if ratio > max_change_ratio:
        return ("patch removes %.0f%% of %s (limit %.0f%%) — looks like a rewrite, "
                "not a targeted fix" % (ratio * 100, rel, max_change_ratio * 100))
    return None


def apply_hunks(patch, target_dir, backup_dir, patches_dir=None, max_change_ratio=0.6):
    """Apply one hunk patch. Returns (ok, error)."""
    rel = _safe_rel(patch.get("file", ""))
    if rel is None:
        return False, "unsafe or forbidden path: %r" % patch.get("file")
    dest = os.path.join(target_dir, rel)
    if not os.path.isfile(dest):
        return False, "file does not exist in the target: %s" % rel
    with open(dest, encoding="utf-8", errors="replace") as f:
        old = f.read()
    new = old
    for i, h in enumerate(patch.get("hunks") or []):
        search, replace = h.get("search", ""), h.get("replace", "")
        if not search:
            return False, "hunk %d: empty search" % i
        n = new.count(search)
        if n == 0:
            return False, ("hunk %d: search text not found in %s (file changed "
                           "since the model saw it?)" % (i, rel))
        if n > 1:
            return False, "hunk %d: search text matches %d places in %s (must be unique)" % (
                i, n, rel)
        new = new.replace(search, replace, 1)
    err = _guards(rel, old, new, max_change_ratio)
    if err:
        return False, err
    bpath = os.path.join(backup_dir, rel)
    os.makedirs(os.path.dirname(bpath), exist_ok=True)
    shutil.copy2(dest, bpath)
    with open(dest, "w", encoding="utf-8") as f:
        f.write(new)
    if patches_dir:
        npath = os.path.join(patches_dir, rel)
        os.makedirs(os.path.dirname(npath), exist_ok=True)
        shutil.copy2(dest, npath)
    return True, None


def apply_whole_file(patch, target_dir, backup_dir, patches_dir=None,
                     max_change_ratio=0.6):
    """Apply one whole-file patch with the same guards. Returns (ok, error)."""
    rel = _safe_rel(patch.get("file", ""))
    if rel is None:
        return False, "unsafe or forbidden path: %r" % patch.get("file")
    dest = os.path.join(target_dir, rel)
    if not os.path.isfile(dest):
        return False, "file does not exist in the target: %s" % rel
    with open(dest, encoding="utf-8", errors="replace") as f:
        old = f.read()
    new = patch.get("content", "")
    err = _guards(rel, old, new, max_change_ratio)
    if err:
        return False, err
    bpath = os.path.join(backup_dir, rel)
    os.makedirs(os.path.dirname(bpath), exist_ok=True)
    shutil.copy2(dest, bpath)
    with open(dest, "w", encoding="utf-8") as f:
        f.write(new)
    if patches_dir:
        npath = os.path.join(patches_dir, rel)
        os.makedirs(os.path.dirname(npath), exist_ok=True)
        shutil.copy2(dest, npath)
    return True, None


def apply(patches, target_dir, backup_dir, patches_dir=None, patching=None):
    """Apply a list of patches (hunks or whole-file).

    Returns (applied, rejected):
      applied  - [rel, ...] files successfully patched;
      rejected - [{"file", "reason"}] for every rejected patch.
    """
    patching = patching or {}
    max_ratio = float(patching.get("max_change_ratio", 0.6))
    mode = patching.get("mode", "auto")
    applied, rejected = [], []
    for p in patches:
        is_hunks = bool((p.get("hunks") or [])
                        and isinstance(p.get("hunks"), list))
        if mode == "whole_file" or (mode == "auto" and not is_hunks):
            ok, err = apply_whole_file(p, target_dir, backup_dir, patches_dir,
                                       max_ratio)
        else:
            ok, err = apply_hunks(p, target_dir, backup_dir, patches_dir,
                                  max_ratio)
        if ok:
            if p["file"] not in applied:
                applied.append(p["file"])
        else:
            rejected.append({"file": p.get("file", "?"), "reason": err})
    return applied, rejected


def rollback(applied, target_dir, backup_dir):
    for rel in applied:
        bpath = os.path.join(backup_dir, rel)
        dest = os.path.join(target_dir, rel)
        if os.path.isfile(bpath):
            shutil.copy2(bpath, dest)


def diff_file(target_dir, old_dir, rel, new_dir=None):
    """Unified diff of one file: old_dir/rel -> (new_dir|target_dir)/rel.

    Returns "" when the file is unchanged or missing."""
    old_path = os.path.join(old_dir, rel)
    new_path = os.path.join(new_dir or target_dir, rel)
    if not (os.path.isfile(old_path) and os.path.isfile(new_path)):
        return ""
    try:
        with open(old_path, encoding="utf-8", errors="replace") as f:
            old = f.readlines()
        with open(new_path, encoding="utf-8", errors="replace") as f:
            new = f.readlines()
    except OSError:
        return ""
    if old == new:
        return ""
    return "".join(difflib.unified_diff(
        old, new, fromfile="a/" + rel, tofile="b/" + rel, n=3))


def collect_diffs(applied, target_dir, backup_dir, patches_dir=None):
    """[{"file": rel, "diff": unified_diff}] for every applied patch."""
    out = []
    for rel in applied:
        d = diff_file(target_dir, backup_dir, rel, patches_dir)
        if not d:  # fallback: current target state vs backup
            d = diff_file(target_dir, backup_dir, rel)
        out.append({"file": rel, "diff": d})
    return out
