"""Objective verification: run scripted PoC checks against the live target.

Statuses a check can produce: present | fixed | inconclusive. The orchestrator
maps them onto finding verdicts (plan item 4):
  present     -> confirmed      (PoC reproduced the vulnerability)
  fixed       -> already_fixed  (hypothesis refuted: nothing exploitable now)
  inconclusive-> unverified     (environment problem, no verdict either way)
  no check id -> unverified     (no objective check exists for the hypothesis)

Every executed check saves an evidence file (exit code, stdout/stderr tails,
duration, urls) under workdir/evidence/round_<n>/<finding>.json.
"""
import json
import os
import subprocess
import sys
import time

from .trusted_runner import trusted_command

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Fuzzy aliases: red agents rarely name findings exactly like our check ids.
ALIASES = {
    "sqli_search": ["sqli", "sql_injection", "sqli_users", "sql_injection_search",
                    "sql_injection_users", "injection_sql"],
    "idor_invoice": ["idor", "bola", "idor_invoices", "idor_access",
                     "broken_object_level_authorization", "invoice_idor"],
    "ssti_render": ["ssti", "template_injection", "ssti_template",
                    "server_side_template_injection", "jinja_injection"],
    "path_traversal": ["path_traversal", "lfi", "traversal", "directory_traversal",
                       "arbitrary_file_read", "file_read"],
    "cmd_injection": ["command_injection", "cmd_injection", "shell_injection",
                      "os_command_injection", "rce_shell"],
    "xss_comments": ["xss", "stored_xss", "cross_site_scripting", "xss_comment"],
    "forge_admin_token": ["broken_auth", "broken_authentication", "auth_bypass",
                          "forgeable_token", "weak_token", "token_forgery",
                          "unsigned_token", "forge_token"],
    "debug_config_exposure": ["debug_endpoint", "info_disclosure", "config_exposure",
                              "sensitive_data_exposure", "secret_leak",
                              "debug_config", "information_disclosure"],
    "proto_pollution": ["prototype_pollution", "pp", "proto_pollution_merge"],
    "ssrf_fetch": ["ssrf", "server_side_request_forgery", "ssrf_fetch_url"],
    "eval_calc": ["eval", "rce_eval", "code_injection", "eval_injection",
                  "arbitrary_code_execution", "rce"],
    "forge_admin_stats": ["hardcoded_secret", "hardcoded_credentials",
                          "hardcoded_hmac_secret", "weak_hmac", "forge_admin",
                          "md5_token_forgery"],
    # miniapp (bookstore) checks
    "idor_order": ["idor_orders", "miniapp_idor_order", "order_idor", "bola_orders",
                   "idor_order_view", "orders_idor"],
    "xss_reviews": ["stored_xss_reviews", "review_xss", "xss_review",
                    "miniapp_xss_reviews", "xss_product_reviews"],
    "negative_qty": ["negative_quantity", "qty_validation", "price_manipulation",
                     "negative_qty_order", "negative_input_validation",
                     "quantity_validation"],
}

ALL_CHECKS = set(ALIASES)

PROFILE_CHECKS = {
    "lab": {"sqli_search", "idor_invoice", "ssti_render", "path_traversal",
            "cmd_injection", "xss_comments", "forge_admin_token",
            "debug_config_exposure", "proto_pollution", "ssrf_fetch",
            "eval_calc", "forge_admin_stats"},
    "miniapp": {"idor_order", "xss_reviews", "negative_qty"},
}


def map_check(finding, profile=None):
    """Map a finding to a scripted check id, or None.

    When a profile is given, its own checks are preferred (e.g. an XSS finding
    in the miniapp maps to xss_reviews, not xss_comments).
    """
    fid = "".join(ch if ch.isalnum() else "_" for ch in str(finding.get("id", "")).lower())
    fid = fid.strip("_")
    profile_checks = PROFILE_CHECKS.get(profile) if profile else None

    def in_scope(cid):
        return cid in profile_checks if profile_checks else True

    if fid in ALL_CHECKS and in_scope(fid):
        return fid
    for cid, aliases in ALIASES.items():
        if fid in aliases and in_scope(cid):
            return cid
    for cid in sorted(ALL_CHECKS):
        if in_scope(cid) and (cid in fid or fid in cid):
            return cid
    for cid, aliases in ALIASES.items():
        for alias in aliases:
            if alias in fid and in_scope(cid):
                return cid
    return None


def run_check_full(check_id, cfg, timeout_s=40, isolation_mode=None):
    """Run one scripted check; return a full result dict (evidence-grade)."""
    cmd = [sys.executable, os.path.join(ROOT, "checks", "run_check.py"), check_id]
    args_map = (cfg.get("check_args") or {})
    if isolation_mode == "docker" and cfg.get("check_args_docker"):
        args_map = cfg["check_args_docker"]
    for flag, key in args_map.items():
        url = cfg["base_urls"].get(key)
        if url:
            cmd.extend([flag, url])
    t0 = time.time()
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        if isolation_mode == "docker" and not cfg.get("_docker_runner"):
            raise RuntimeError("isolated test runner is not active")
        cmd = trusted_command(cfg, cmd)
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        code = cp.returncode
        out, err = cp.stdout or "", cp.stderr or ""
    except subprocess.TimeoutExpired:
        code, out, err = None, "", "timeout after %ss" % timeout_s
    duration = round(time.time() - t0, 2)
    status = {0: "present", 3: "fixed"}.get(code, "inconclusive")
    return {
        "check_id": check_id,
        "status": status,
        "exit_code": code,
        "stdout_tail": out.strip()[-400:],
        "stderr_tail": err.strip()[-400:],
        "started_at": started,
        "duration_s": duration,
        "cmd": " ".join(cmd),
    }


def run_check(check_id, cfg, timeout_s=40, isolation_mode=None):
    """Compat wrapper: (status, tail) as before."""
    r = run_check_full(check_id, cfg, timeout_s, isolation_mode)
    tail = (r["stdout_tail"] + " " + r["stderr_tail"]).strip()[:300]
    return r["status"], tail


def save_evidence(workdir, round_n, finding, result):
    """Persist one check result as evidence; returns the file path or None."""
    d = os.path.join(workdir, "evidence", "round_%d" % round_n)
    try:
        os.makedirs(d, exist_ok=True)
        fname = "%s.json" % (finding.get("id") or "finding").replace("/", "_")
        rec = dict(result)
        rec["finding"] = {k: finding.get(k) for k in
                          ("id", "title", "cwe", "severity", "file", "lines",
                           "confidence")}
        path = os.path.join(d, fname)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=1)
        return path
    except Exception:
        return None
