"""Functional (availability) test suite runner (config-driven)."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build_cmd(cfg):
    cmd = [sys.executable, os.path.join(ROOT, cfg["functional_test"])]
    for flag, key in (cfg.get("functional_args") or {}).items():
        url = cfg["base_urls"].get(key)
        if url:
            cmd.extend([flag, url])
    return cmd


def run_functional(cfg, timeout_s=180):
    try:
        cp = subprocess.run(build_cmd(cfg), capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return False, "functional tests timed out"
    out = ((cp.stdout or "") + (cp.stderr or "")).strip()
    return cp.returncode == 0, out[-2000:]
