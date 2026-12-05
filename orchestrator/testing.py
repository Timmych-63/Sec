"""Test-suite runners (config-driven).

  run_functional  - availability suite; the gate after every patch;
  run_base_logic  - independent business-logic suite (plan item 6): separate
                    tests derived from BASE_LOGIC.md, run after the architect
                    approved the patches, before re-verification.
"""
import os
import subprocess
import sys

from .trusted_runner import trusted_command

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_suite(path_key, args_key, cfg, timeout_s):
    rel = cfg.get(path_key)
    if not rel:
        return True, "", "skipped: no %s configured" % path_key
    path = os.path.join(ROOT, rel)
    if not os.path.isfile(path):
        return True, "", "skipped: %s not found" % rel
    cmd = [sys.executable, path]
    for flag, key in (cfg.get(args_key) or {}).items():
        url = cfg["base_urls"].get(key)
        if url:
            cmd.extend([flag, url])
    try:
        cmd = trusted_command(cfg, cmd)
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return False, "%s timed out" % path_key, None
    out = ((cp.stdout or "") + (cp.stderr or "")).strip()
    return cp.returncode == 0, out[-2000:], None


def build_cmd(cfg):
    cmd = [sys.executable, os.path.join(ROOT, cfg["functional_test"])]
    for flag, key in (cfg.get("functional_args") or {}).items():
        url = cfg["base_urls"].get(key)
        if url:
            cmd.extend([flag, url])
    return cmd


def run_functional(cfg, timeout_s=180):
    ok, out, _skip = _run_suite("functional_test", "functional_args", cfg, timeout_s)
    return ok, out


def run_base_logic(cfg, timeout_s=180):
    """(ok, output, skip_reason). skip_reason is set when the suite is absent."""
    return _run_suite("base_logic_test", "base_logic_args", cfg, timeout_s)
