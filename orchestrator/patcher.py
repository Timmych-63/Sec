"""Apply/rollback whole-file patches with backup copies + diff helpers."""
import difflib
import os
import shutil


def _safe_rel(file_path):
    rel = os.path.normpath(file_path).lstrip("/\\").replace("\\", "/")
    if rel.startswith("..") or os.path.isabs(rel) or not rel:
        return None
    return rel


def apply(patches, target_dir, backup_dir, patches_dir=None):
    """Apply patches (only to files that already exist).

    backup_dir gets the pre-patch copy, patches_dir (if given) gets the
    post-patch copy - so the exact blue-team change can be diffed later even
    after rollbacks or later rounds.
    """
    applied = []
    for p in patches:
        rel = _safe_rel(p["file"])
        if rel is None:
            continue
        dest = os.path.join(target_dir, rel)
        if not os.path.isfile(dest):
            continue
        bpath = os.path.join(backup_dir, rel)
        os.makedirs(os.path.dirname(bpath), exist_ok=True)
        shutil.copy2(dest, bpath)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(p["content"])
        if patches_dir:
            npath = os.path.join(patches_dir, rel)
            os.makedirs(os.path.dirname(npath), exist_ok=True)
            shutil.copy2(dest, npath)
        applied.append(rel)
    return applied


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
