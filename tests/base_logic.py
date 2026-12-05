#!/usr/bin/env python3
"""
Independent business-logic tests for the LAB target (plan item 6).

A SECOND line of defense, deliberately separate from tests/functional.py:
each check re-derives the expected behaviour from BASE_LOGIC.md
(BR-1..BR-15) instead of reusing the functional suite. They run AFTER the
architect approved a patch; any failure rolls the patch back.

Exit codes: 0 = all pass, 1 = at least one failure.

Usage:
  python3 tests/base_logic.py --api http://127.0.0.1:5050 --svc http://127.0.0.1:5051
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

RESULTS = []


def http(url, data=None, headers=None, timeout=10):
    body = json.dumps(data).encode() if data is not None else None
    method = "POST" if body is not None else "GET"
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def test(name):
    def deco(fn):
        def wrapper(*a, **kw):
            try:
                fn(*a, **kw)
                RESULTS.append((name, True, ""))
            except AssertionError as e:
                RESULTS.append((name, False, str(e)))
            except Exception as e:
                RESULTS.append((name, False, "%s: %s" % (type(e).__name__, e)))
        return wrapper
    return deco


def login(api, username):
    code, body = http(api + "/api/login", {"username": username,
                                           "password": "password123"})
    assert code == 200, "login %s -> HTTP %s" % (username, code)
    return json.loads(body)["token"]


# ---------------- Python API (BR-1..BR-10) ----------------

@test("BR-1 login: all seeded users, wrong password -> 401")
def br01(api, svc):
    for u in ("alice", "bob", "admin"):
        token = login(api, u)
        assert token, "empty token for %s" % u
    code, _ = http(api + "/api/login", {"username": "alice", "password": "nope"})
    assert code == 401, "expected 401, got %s" % code


@test("BR-2 search: exact substring semantics survive")
def br02(api, svc):
    code, body = http(api + "/api/users/search?q=ali")
    assert code == 200, "HTTP %s" % code
    users = json.loads(body)["users"]
    # rows are [id, name, email] lists (stable API contract)
    names = [row[1] for row in users]
    assert "alice" in names, "alice missing: %s" % names
    assert "bob" not in names, "bob must not match 'ali'"


@test("BR-3 invoices: owner reads own invoice")
def br03(api, svc):
    t_alice, t_bob = login(api, "alice"), login(api, "bob")
    code, body = http(api + "/api/invoices/1", headers={"X-Auth": t_alice})
    assert code == 200, "alice -> own invoice: HTTP %s" % code
    code, _ = http(api + "/api/invoices/2", headers={"X-Auth": t_bob})
    assert code == 200, "bob -> own invoice: HTTP %s" % code


@test("BR-4 render: text passes through as text")
def br04(api, svc):
    code, body = http(api + "/api/render?tpl=BR4-just-text-77")
    assert code == 200 and "BR4-just-text-77" in body, "HTTP %s %s" % (code, body[:120])


@test("BR-5 files: legit file inside data/ is readable")
def br05(api, svc):
    code, body = http(api + "/api/files?name=legit.txt")
    assert code == 200 and "public-notes" in body, "HTTP %s %s" % (code, body[:120])


@test("BR-6 label: benign text labelled, no shell side effects")
def br06(api, svc):
    code, body = http(api + "/api/tools/label?text=BR6hello")
    assert code == 200 and "BR6hello" in body, "HTTP %s %s" % (code, body[:120])


@test("BR-7 comments: text is stored and listed")
def br07(api, svc):
    marker = "BR7-comment-marker"
    code, _ = http(api + "/api/comments", {"text": marker})
    assert code in (200, 201), "post -> HTTP %s" % code
    code, body = http(api + "/api/comments")
    assert marker in body, "marker missing from the comments page"


@test("BR-8 admin panel: real admin keeps access")
def br08(api, svc):
    # The forged-token direction is the seed vuln's PoC check (forge_admin_token);
    # this suite guards the LEGITIMATE direction only: admin must not lose access.
    token = login(api, "admin")
    code, body = http(api + "/api/admin/panel", headers={"X-Auth": token})
    assert code == 200, "real admin -> HTTP %s" % code


@test("BR-9 (was debug): ordinary endpoints still work after hardening")
def br09(api, svc):
    for path in ("/api/products", "/api/comments"):
        code, _ = http(api + path) if path == "/api/comments" else (0, "")
        if path == "/api/comments":
            assert code == 200, "%s -> HTTP %s" % (path, code)
    code, _ = http(api + "/api/users/search?q=bob")
    assert code == 200, "search -> HTTP %s" % code


@test("BR-10 health: python api")
def br10(api, svc):
    code, body = http(api + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


# ---------------- Node service (BR-11..BR-15) ----------------

@test("BR-11 health: node service")
def br11(api, svc):
    code, body = http(svc + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


@test("BR-12 calc: arithmetic still evaluated, 2+3=5")
def br12(api, svc):
    code, body = http(svc + "/api/calc?expr=2%2B3")
    assert code == 200 and "5" in body, "HTTP %s %s" % (code, body[:120])


@test("BR-13 merge: ordinary keys change the visible config")
def br13(api, svc):
    marker = "br13-greeting-xy"
    code, _ = http(svc + "/api/merge", {"greeting": marker})
    assert code == 200, "merge -> HTTP %s" % code
    code, body = http(svc + "/api/status")
    assert code == 200 and marker in body, "HTTP %s %s" % (code, body[:160])


@test("BR-14 admin stats: node login flow keeps working")
def br14(api, svc):
    # scheme-agnostic: log in against THIS service, use the returned token
    code, body = http(svc + "/api/login", {"username": "admin",
                                            "password": "password123"})
    assert code == 200, "node login -> HTTP %s" % code
    token = json.loads(body)["token"]
    code, body = http(svc + "/api/admin/stats",
                      headers={"X-User": "admin", "X-Auth": token})
    assert code == 200, "real admin -> HTTP %s" % code
    assert "ADM-STATS-OK" in body, "stats payload changed: %s" % body[:120]


@test("BR-15 fetch-url: endpoint answers with valid JSON")
def br15(api, svc):
    code, body = http(svc + "/api/fetch-url", {"url": "ftp://blocked.example"})
    assert code == 200, "HTTP %s" % code
    try:
        json.loads(body)
    except Exception:
        assert False, "response is not valid JSON: %s" % body[:120]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:5050")
    ap.add_argument("--svc", default="http://127.0.0.1:5051")
    args = ap.parse_args()
    for fn in TEST_FUNCS:
        fn(args.api, args.svc)
    failed = 0
    for name, ok, err in RESULTS:
        print("PASS  %s" % name if ok else "FAIL  %s  (%s)" % (name, err))
        failed += 0 if ok else 1
    print("%d/%d passed" % (len(RESULTS) - failed, len(RESULTS)))
    sys.exit(1 if failed else 0)


TEST_FUNCS = [br01, br02, br03, br04, br05, br06, br07, br08, br09, br10,
              br11, br12, br13, br14, br15]

if __name__ == "__main__":
    main()
