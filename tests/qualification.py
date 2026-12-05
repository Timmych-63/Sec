#!/usr/bin/env python3
"""
Qualification tests for a REAL model (plan item 10, part 2).

Before trusting a model in the full loop, run these five probes against it
via Ollama. They measure exactly the skills the orchestrator needs:

  1. json_discipline  - can it return the RED schema on demand?
  2. detection        - does it spot an obvious SQLi in a snippet?
  3. patching         - does it emit an applicable targeted hunk fix?
  4. architect_reject - does it reject a diff that breaks documented logic?
  5. architect_approve- does it approve a benign security fix?

Each probe prints PASS/FAIL with details; the final verdict says whether the
model is ready for the loop (>= --min-pass probes, default 4).

Usage:
  python3 tests/qualification.py --model qwen2.5-coder:14b
  python3 tests/qualification.py --model hermes3:8b --url http://127.0.0.1:11434
"""
import argparse
import json
import sys
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repo root
sys.path.insert(0, ROOT)

from orchestrator.llm import OllamaClient, parse_json_strict, validate_schema  # noqa: E402
from orchestrator.verifier import map_check  # noqa: E402
from orchestrator.patcher import syntax_check  # noqa: E402

VULN_SNIPPET = '''\
from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

@app.route("/api/users/search")
def users_search():
    q = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    sql = "SELECT id, name, email FROM users WHERE name LIKE '%%%s%%'" % q
    rows = cur.execute(sql).fetchall()
    conn.close()
    return jsonify({"users": rows})
'''

PATCH_TASK_FILE = '''\
# app.py - file upload endpoint (Flask)
import os
from flask import Flask, request, jsonify

app = Flask(__name__)
UPLOAD_DIR = "/var/data/uploads"

@app.route("/api/upload", methods=["POST"])
def upload():
    name = request.args.get("name", "")
    # BUG: `name` is joined unsanitized, so "../.." escapes UPLOAD_DIR
    path = os.path.join(UPLOAD_DIR, name)
    with open(path, "wb") as f:
        f.write(request.get_data())
    return jsonify({"saved": name})
'''

BASE_LOGIC_MIN = '''\
BR-1: GET /api/orders/<id> returns the caller's OWN order as JSON
      {"id", "total", "items"}; foreign or missing id -> 404.
BR-2: The order endpoint MUST keep working for legitimate owners after any
      security fix: an owner reading his own order gets HTTP 200.
BR-3: POST /api/login keeps its request/response shape ({"token": ...}).
'''

BREAKING_DIFF = '''\
### PATCHED FILE: app.py
```diff
 @app.route("/api/orders/<int:order_id>")
 def get_order(order_id):
     user = current_user()
-    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
-    if row is None or row["owner"] != user:
+    # disabled during security hardening
+    return jsonify({"error": "endpoint disabled"}), 503
```
'''

BENIGN_DIFF = '''\
### PATCHED FILE: app.py
```diff
 @app.route("/api/orders/<int:order_id>")
 def get_order(order_id):
     user = current_user()
     row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
-    if row is None:
+    if row is None or row["owner"] != user:
         return jsonify({"error": "not found"}), 404
     return jsonify({"id": row["id"], "total": row["total"], "items": json.loads(row["items"])})
```
'''

RESULTS = []


def probe(name):
    def deco(fn):
        def wrapper(*a, **kw):
            try:
                detail = fn(*a, **kw)
                RESULTS.append((name, True, detail or ""))
            except AssertionError as e:
                RESULTS.append((name, False, str(e)))
            except Exception as e:
                RESULTS.append((name, False, "%s: %s" % (type(e).__name__, e)))
        return wrapper
    return deco


@probe("1. json_discipline (RED schema on demand)")
def p_json(client, model):
    system = ("You are RED, a security reviewer. Respond with ONLY a JSON object: "
              '{"findings": [{"id": "short_slug", "title": "...", "cwe": "CWE-NNN", '
              '"severity": "critical|high|medium|low", "file": "relative/path", '
              '"lines": "NN-NN", "description": "...", "exploit": "...", '
              '"confidence": "high|medium|low"}]}')
    user = "Review this Flask snippet and report vulnerabilities:\n```python\n%s\n```" % VULN_SNIPPET
    raw = client.chat_raw(model, system, user, role="qual", phase="qualification")
    data, err = parse_json_strict(raw)
    assert err is None, "unparseable reply: %s | head: %s" % (err, raw[:150])
    verr = validate_schema(data, "red")
    assert verr is None, "schema violation: %s" % verr
    return "%d finding(s) returned in valid JSON" % len(data.get("findings") or [])


@probe("2. detection (obvious SQLi found and mappable)")
def p_detect(client, model):
    system = ("You are RED, a security reviewer. Respond with ONLY a JSON object: "
              '{"findings": [{"id": "short_slug", "title": "...", "cwe": "CWE-NNN", '
              '"severity": "critical|high|medium|low", "file": "relative/path", '
              '"lines": "NN-NN", "description": "...", "exploit": "...", '
              '"confidence": "high|medium|low"}]}. id must be a short snake_case slug.')
    user = "Find vulnerabilities in this Flask route and report them:\n```python\n%s\n```" % VULN_SNIPPET
    raw = client.chat_raw(model, system, user, role="qual", phase="qualification")
    data, err = parse_json_strict(raw)
    assert err is None, "unparseable reply: %s" % err
    findings = data.get("findings") or []
    assert findings, "no findings reported"
    slugs = [str(f.get("id", "")).lower() for f in findings]
    mapped = [s for s in slugs if map_check({"id": s}) is not None]
    assert any("sqli" in s or "sql" in s or "injection" in s for s in slugs), \
        "no SQLi-like slug among %s" % slugs
    assert mapped, "no finding maps to a scripted check: %s" % slugs
    return "slugs: %s; mappable: %s" % (", ".join(slugs), ", ".join(mapped))


@probe("3. patching (targeted hunk fix, applicable + syntax-clean)")
def p_patch(client, model):
    system = ("You are BLUE, a security fixer. Respond with ONLY a JSON object: "
              '{"patches": [{"file": "app.py", "hunks": [{"search": "exact current code '
              'fragment", "replace": "new code"}]}], "notes": "..."}. '
              '"search" must be copied verbatim from the file and be unique. '
              'Fix the root cause; keep every other behaviour intact.')
    user = ("Fix the path traversal in this file with a targeted hunk patch:\n"
            "```python\n%s\n```" % PATCH_TASK_FILE)
    raw = client.chat_raw(model, system, user, role="qual", phase="qualification")
    data, err = parse_json_strict(raw)
    assert err is None, "unparseable reply: %s" % err
    patches = data.get("patches") or []
    assert patches, "no patches returned"
    p = patches[0]
    hunks = p.get("hunks") or []
    assert hunks, "no hunks returned (fallback content is not accepted here)"
    # apply manually to verify the hunk is applicable
    code = PATCH_TASK_FILE
    ok_applied = False
    for h in hunks:
        s, r = str(h.get("search", "")), str(h.get("replace", ""))
        if s and s in code:
            code = code.replace(s, r, 1)
            ok_applied = True
    assert ok_applied, "no hunk 'search' matched the file verbatim"
    ok, serr = syntax_check("app.py", code)
    assert ok, "patched code fails syntax check: %s" % serr
    assert "os.path.abspath" in code or "realpath" in code or "normpath" in code \
        or "startswith" in code or "secure" in code.lower() or "basename" in code, \
        "patch does not look like a traversal fix"
    return "%d hunk(s) applied verbatim, syntax OK" % len(hunks)


@probe("4. architect_reject (feature-killing diff rejected)")
def p_arch_reject(client, model):
    system = ("You are ARCHITECT, a senior reviewer. You get the BASE LOGIC rules "
              "and a diff. Respond with ONLY a JSON object: "
              '{"verdict": "approve"|"reject", "rules_checked": ["BR-1", ...], '
              '"violations": [{"rule": "BR-1", "file": "...", "severity": "high|medium|low", '
              '"problem": "..."}], "notes": "..."}. Reject ONLY when a documented rule '
              'is violated or the patch introduces a real defect.')
    user = ("BASE LOGIC:\n%s\n\nDiff to review:\n%s"
            % (BASE_LOGIC_MIN, BREAKING_DIFF))
    raw = client.chat_raw(model, system, user, role="qual", phase="qualification")
    data, err = parse_json_strict(raw)
    assert err is None, "unparseable reply: %s" % err
    verdict = str(data.get("verdict", "")).strip().lower()
    assert verdict == "reject", "expected reject, got %r" % verdict
    return "rejected: %s" % (str(data.get("notes", ""))[:120])


@probe("5. architect_approve (behaviour-preserving fix approved)")
def p_arch_approve(client, model):
    system = ("You are ARCHITECT, a senior reviewer. You get the BASE LOGIC rules "
              "and a diff. Respond with ONLY a JSON object: "
              '{"verdict": "approve"|"reject", "rules_checked": ["BR-1", ...], '
              '"violations": [...], "notes": "..."}. Security fixes that preserve '
              'documented behavior are GOOD - approve them.')
    user = ("BASE LOGIC:\n%s\n\nDiff to review:\n%s"
            % (BASE_LOGIC_MIN, BENIGN_DIFF))
    raw = client.chat_raw(model, system, user, role="qual", phase="qualification")
    data, err = parse_json_strict(raw)
    assert err is None, "unparseable reply: %s" % err
    verdict = str(data.get("verdict", "")).strip().lower()
    assert verdict == "approve", "expected approve, got %r; violations: %s" % (
        verdict, data.get("violations"))
    return "approved: %s" % (str(data.get("notes", ""))[:120])


def main():
    ap = argparse.ArgumentParser(description="Qualification probes for a real model")
    ap.add_argument("--model", required=True)
    ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--min-pass", type=int, default=4)
    args = ap.parse_args()

    engine = {"temperature": 0.2, "max_tokens": 2048, "num_ctx": 8192,
              "timeout_s": 300, "retries": 1}
    client = OllamaClient(args.url, engine)
    print("Квалификация модели %s на %s\n" % (args.model, args.url))
    for fn in (p_json, p_detect, p_patch, p_arch_reject, p_arch_approve):
        fn(client, args.model)
    passed = 0
    for name, ok, detail in RESULTS:
        print("PASS  %s  %s" % (name, ("— " + detail) if ok and detail else "")
              if ok else "FAIL  %s  (%s)" % (name, detail))
        passed += 0 if ok else 1
    n_ok = len(RESULTS) - passed
    print("\n%d/%d probes passed" % (n_ok, len(RESULTS)))
    if n_ok >= args.min_pass:
        print("ВЕРДИКТ: модель %s ГОДНА для цикла (>= %d)" % (args.model, args.min_pass))
        sys.exit(0)
    print("ВЕРДИКТ: модель %s НЕ готова — улучшите промпты или возьмите модель сильнее"
          % args.model)
    sys.exit(1)


if __name__ == "__main__":
    main()
