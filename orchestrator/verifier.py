"""Objective verification: run scripted PoC checks against the live target."""
import os
import subprocess
import sys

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


def map_check(finding):
    """Map a finding to a scripted check id, or None."""
    fid = "".join(ch if ch.isalnum() else "_" for ch in str(finding.get("id", "")).lower())
    fid = fid.strip("_")
    if fid in ALL_CHECKS:
        return fid
    for cid, aliases in ALIASES.items():
        if fid in aliases:
            return cid
    for cid in sorted(ALL_CHECKS):
        if cid in fid or fid in cid:
            return cid
    for cid, aliases in ALIASES.items():
        for alias in aliases:
            if alias in fid:
                return cid
    return None


def run_check(check_id, cfg, timeout_s=40):
    """Run one scripted check. Returns (status, tail) with status in
    present|fixed|inconclusive."""
    cmd = [sys.executable, os.path.join(ROOT, "checks", "run_check.py"), check_id]
    for flag, key in (cfg.get("check_args") or {}).items():
        url = cfg["base_urls"].get(key)
        if url:
            cmd.extend([flag, url])
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return "inconclusive", "timeout"
    tail = ((cp.stdout or "") + (cp.stderr or ""))[-300:].strip()
    return {0: "present", 3: "fixed"}.get(cp.returncode, "inconclusive"), tail
