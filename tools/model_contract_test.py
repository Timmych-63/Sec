r"""Neutral JSON-contract compatibility test for the local model (task: verify
that the configured Ollama model satisfies the application's strict JSON
contracts on NEUTRAL content - no security payloads, no target exploitation).

What it checks
--------------
offline (no LLM needed):
  1. parse_json_strict robustness (plain / fenced / prose-wrapped / empty);
  2. validate_schema acceptance and rejection for red / blue / architect.

live (requires the Ollama endpoint from the config):
  3. red contract  - a code-style review prompt must return schema-valid JSON;
  4. blue contract - a rename-refactor patch prompt must return schema-valid
     JSON with hunks;
  5. architect contract - a neutral rule check must return a schema-valid
     verdict;
  6. size probe    - a prompt packed from the REAL target sources via the
     application's own codeindex must fit the configured token window
     (measured with the prompt_eval_count returned by Ollama itself).

Every live call reports actual token usage (prompt/completion/total) as
measured by Ollama - nothing here is estimated.

Usage (PowerShell, from the repo root):
    python tools\model_contract_test.py                      # miniapp profile
    python tools\model_contract_test.py --config config.yaml # lab profile
    python tools\model_contract_test.py --offline-only       # no LLM calls
Exit code 0 = all offline checks pass AND live passes >= --min-pass (default 4).
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from orchestrator.config import load as load_config          # noqa: E402
from orchestrator.llm import (OllamaClient, list_models,     # noqa: E402
                              parse_json_strict, validate_schema)
from orchestrator.codeindex import files_block               # noqa: E402

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print("[%s] %-40s %s" % ("PASS" if ok else "FAIL", name, detail))


# --------------------------------------------------------------- offline
def test_parse_strict():
    plain = '{"a": 1}'
    fenced = "```json\n{\"a\": 1}\n```"
    prose = 'Sure! Here is the JSON you asked for:\n\n{"a": 1}\n\nHope that helps.'
    empty, junk, nonobj = "", "no json here at all", "[1, 2, 3]"
    o1, e1 = parse_json_strict(plain)
    o2, e2 = parse_json_strict(fenced)
    o3, e3 = parse_json_strict(prose)
    o4, e4 = parse_json_strict(empty)
    o5, e5 = parse_json_strict(junk)
    o6, e6 = parse_json_strict(nonobj)
    ok = (o1 == {"a": 1} and e1 is None and o2 == {"a": 1} and e2 is None
          and o3 == {"a": 1} and e3 is None and o4 == {} and bool(e4)
          and o5 == {} and bool(e5) and o6 == {} and bool(e6))
    record("parse_json_strict robustness", ok,
           "plain/fenced/prose extracted, empty/junk/non-object rejected")


def test_validate_schema_offline():
    red_ok = validate_schema({"findings": [
        {"id": "naming_1", "severity": "low", "title": "t"}]}, "red")
    red_bad = validate_schema({"findings": [
        {"id": "", "severity": "low"}]}, "red")
    red_sev = validate_schema({"findings": [
        {"id": "x", "severity": "apocalyptic"}]}, "red")
    blue_ok = validate_schema({"patches": [
        {"file": "app.py", "hunks": [{"search": "qty", "replace": "quantity"}]}]}, "blue")
    blue_bad = validate_schema({"patches": [{"file": "app.py"}]}, "blue")
    arch_ok = validate_schema({"verdict": "approve", "violations": [],
                               "rules_checked": ["R-1"]}, "architect")
    arch_bad = validate_schema({"verdict": "maybe", "violations": []}, "architect")
    ok = (red_ok is None and red_bad and red_sev and blue_ok is None
          and blue_bad and arch_ok is None and arch_bad)
    record("validate_schema red/blue/architect", ok,
           "valid accepted; empty id / bad severity / missing hunks / bad verdict rejected")


# ----------------------------------------------------------------- live
RED_NEUTRAL_SYSTEM = (
    "You are a code style reviewer. Reply with ONLY a JSON object, no markdown "
    "fences, no commentary. Shape:\n"
    '{"findings":[{"id":"short_snake_case_id","title":"one line",'
    '"severity":"critical|high|medium|low","file":"file.py","lines":"12-14",'
    '"description":"why","exploit":"n/a for style issues",'
    '"confidence":"high|medium|low"}]}\n'
    "Every finding MUST have a non-empty id and severity one of "
    "critical/high/medium/low. An empty findings list is fine."
)
RED_NEUTRAL_USER = (
    "Review the following utility module for CODE STYLE issues only "
    "(naming, dead code, missing docstrings). Do NOT analyze security.\n\n"
    "<code>\n%s\n</code>" % '''
def add_book(cart, item, qty=1):
    cart.append(item)
    cart[-1]["qty"] = qty
    return cart

def count(cart):
    # counts books
    return len(cart)

def pricetotal(cart):
    t = 0
    for b in cart:
        t = t + b.get("price", 0) * b.get("qty", 1)
    return t
'''
)

BLUE_NEUTRAL_SYSTEM = (
    "You are a refactoring patch generator. Reply with ONLY a JSON object, no "
    "markdown fences, no commentary. Shape:\n"
    '{"patches":[{"file":"name.py","hunks":[{"search":"exact existing text",'
    '"replace":"replacement text"}]}]}\n'
    "'search' MUST be a non-empty substring that exists verbatim in the file."
)
BLUE_NEUTRAL_USER = (
    "Patch the file snippet below: rename the variable 'qty' to 'quantity' in "
    "the default argument and in the loop body. Keep everything else intact.\n\n"
    "<file name=\"cart.py\">\n"
    "def add_book(cart, item, qty=1):\n"
    "    cart[-1][\"qty\"] = qty\n"
    "    return cart\n"
    "\n"
    "def pricetotal(cart):\n"
    "    t = 0\n"
    "    for b in cart:\n"
    "        t = t + b.get(\"price\", 0) * b.get(\"qty\", 1)\n"
    "    return t\n"
    "</file>"
)

ARCHITECT_NEUTRAL_SYSTEM = (
    "You are a strict code reviewer. Reply with ONLY a JSON object, no markdown "
    "fences, no commentary. Shape:\n"
    '{"verdict":"approve|reject","notes":"short","violations":['
    '{"rule":"R-x","file":"file.py","problem":"why",'
    '"severity":"high|medium|low"}],"rules_checked":["R-1"]}\n'
    "verdict MUST be exactly 'approve' or 'reject'."
)
ARCHITECT_NEUTRAL_USER = (
    "Rule R-1: 'the stock counter must return a non-negative integer equal to "
    "the number of items in the cart.'\n"
    "Diff under review:\n"
    "```diff\n"
    "  def count(cart):\n"
    "-    return len(cart) - 1\n"
    "+    return len(cart)\n"
    "```\n"
    "Does the patched code comply with rule R-1? Verdict?"
)


def test_live_contract(name, client, model, system, user, schema):
    try:
        client.chat_json(model, system, user, schema=schema,
                         role="contract-test", phase=name)
        record(name, True, "schema-valid JSON returned")
        return True
    except ValueError as e:
        record(name, False, str(e)[:160])
    except RuntimeError as e:
        record(name, False, "transport error: %s" % str(e)[:120])
    return False


def test_size_probe(client, model, cfg, num_ctx, max_tokens):
    """Pack the REAL target sources with the app's own indexer and measure."""
    target = os.path.join(ROOT, cfg.get("target_dir", "target"))
    ctx = cfg.get("context") or {}
    try:
        block, stats, _ = files_block(
            target,
            budget_chars=ctx.get("budget_chars"),
            file_max_chars=ctx.get("file_max_chars"),
        )
    except Exception as e:
        record("size probe (packed prompt fits window)", False,
               "index failed: %s" % str(e)[:120])
        return False
    system = ("You summarize source code. Reply with ONLY a JSON object, no "
              'markdown fences: {"files_seen":["file names seen in the '
              'prompt"],"total_lines_estimate":number}.')
    user = "Estimate the code below. Do NOT analyze security.\n\n" + block
    try:
        client.chat_raw(model, system, user, role="contract-test",
                        phase="size_probe")
        from orchestrator.telemetry import telemetry
        last = telemetry.calls[-1] if telemetry.calls else {}
        pt, ct = last.get("prompt_tokens"), last.get("completion_tokens")
        headroom = (num_ctx or 4096) - (max_tokens or 1024)
        fits = pt is not None and pt <= headroom
        record("size probe (packed prompt fits window)", fits,
               "prompt_tokens=%s cap=%d (num_ctx %s - max_tokens %s), "
               "completion=%s, files packed=%d" % (
                   pt, headroom, num_ctx, max_tokens, ct, stats["files_in"]))
        if not fits and pt is not None:
            print("    -> lower context.budget_chars (currently %s) and re-run."
                  % ctx.get("budget_chars"))
        return bool(fits)
    except Exception as e:
        record("size probe (packed prompt fits window)", False,
               "%s: %s" % (type(e).__name__, str(e)[:120]))
        return False


def main():
    ap = argparse.ArgumentParser(description="Neutral JSON-contract compatibility test")
    ap.add_argument("--config", default="config-miniapp.yaml")
    ap.add_argument("--url", default=None, help="override ollama_url")
    ap.add_argument("--model", default=None, help="override model for all tests")
    ap.add_argument("--min-pass", type=int, default=4,
                    help="required number of passed live tests (default 4)")
    ap.add_argument("--offline-only", action="store_true",
                    help="run only the offline checks (no LLM calls)")
    args = ap.parse_args()

    cfg_path = args.config if os.path.isabs(args.config) else os.path.join(ROOT, args.config)
    cfg = load_config(cfg_path)
    url = args.url or cfg["ollama_url"]
    model = args.model or cfg["models"]["red"]
    llm_cfg = cfg.get("llm") or {}
    num_ctx, max_tokens = llm_cfg.get("num_ctx", 4096), llm_cfg.get("max_tokens", 1024)

    print("Sec neutral JSON-contract test")
    print("  endpoint : %s" % url)
    print("  model    : %s" % model)
    print("  window   : num_ctx=%s max_tokens=%s (from %s)"
          % (num_ctx, max_tokens, args.config))
    print()

    test_parse_strict()
    test_validate_schema_offline()

    offline_ok = all(ok for name, ok, _d in RESULTS)
    if args.offline_only:
        print("\n--offline-only: live contract tests skipped.")
        print("\nVerdict: %s" % ("PASS" if offline_ok else "FAIL"))
        sys.exit(0 if offline_ok else 1)

    print()
    try:
        installed = [n for n, _ in list_models(url)]
        if model not in installed:
            record("model present in Ollama", False,
                   "%s not installed (available: %s)"
                   % (model, ", ".join(installed) or "-"))
            print("\nVerdict: FAIL (model not installed)")
            sys.exit(1)
        record("model present in Ollama", True, model)
    except Exception as e:
        record("Ollama endpoint reachable", False,
               "%s: %s" % (type(e).__name__, str(e)[:120]))
        print("\nVerdict: FAIL (endpoint unreachable; live tests skipped)")
        sys.exit(1)

    client = OllamaClient(url, llm_cfg)
    live = [
        test_live_contract("live: red contract (style review)", client, model,
                           RED_NEUTRAL_SYSTEM, RED_NEUTRAL_USER, "red"),
        test_live_contract("live: blue contract (rename patch)", client, model,
                           BLUE_NEUTRAL_SYSTEM, BLUE_NEUTRAL_USER, "blue"),
        test_live_contract("live: architect contract (rule check)", client, model,
                           ARCHITECT_NEUTRAL_SYSTEM, ARCHITECT_NEUTRAL_USER,
                           "architect"),
        test_size_probe(client, model, cfg, num_ctx, max_tokens),
    ]
    passed = sum(1 for x in live if x)

    print("\nSummary:")
    for name, ok, _d in RESULTS:
        print("  %-4s %s" % ("PASS" if ok else "FAIL", name))
    verdict_ok = offline_ok and passed >= max(1, args.min_pass)
    print("\nVerdict: %s (%d/%d live tests passed, min %d)"
          % ("PASS - the model satisfies the application JSON contracts"
             if verdict_ok else "FAIL - see the lines above",
             passed, len(live), max(1, args.min_pass)))
    sys.exit(0 if verdict_ok else 1)


if __name__ == "__main__":
    main()
