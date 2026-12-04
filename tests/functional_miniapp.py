#!/usr/bin/env python3
"""
Functional (availability) tests for the miniapp ("Bookmart") target.

Scheme-agnostic: they log in via POST /api/login and use the returned token,
so blue-team fixes (token scheme changes included) must keep them passing.
These tests encode the LEGITIMATE part of BASE_LOGIC.md (BR-1..BR-9).

Exit codes: 0 = all pass, 1 = at least one failure.

Usage:
  python3 tests/functional_miniapp.py --app http://127.0.0.1:5055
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


TOKENS = {}


def login(app, username):
    if username in TOKENS:
        return TOKENS[username]
    code, body = http(app + "/api/login", {"username": username, "password": "password123"})
    assert code == 200, "login %s -> HTTP %s" % (username, code)
    token = json.loads(body)["token"]
    TOKENS[username] = token
    return token


@test("app: health")
def t01(app):
    code, body = http(app + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


@test("app: login ok / wrong password rejected")
def t02(app):
    login(app, "alice")
    code, _ = http(app + "/api/login", {"username": "alice", "password": "wrong"})
    assert code == 401, "expected 401, got %s" % code


@test("app: catalog lists products")
def t03(app):
    code, body = http(app + "/api/products")
    assert code == 200 and "Clean Code" in body, "HTTP %s %s" % (code, body[:120])


@test("app: product page renders")
def t04(app):
    code, body = http(app + "/api/products/1")
    assert code == 200 and "Clean Code" in body, "HTTP %s %s" % (code, body[:120])


@test("app: order with positive qty works and totals correctly")
def t05(app):
    token = login(app, "alice")
    code, body = http(app + "/api/orders", {"items": [{"product_id": 1, "qty": 1}]},
                      headers={"X-Auth": token})
    assert code == 200, "HTTP %s %s" % (code, body[:120])
    order = json.loads(body)["order"]
    assert abs(order["total"] - 32.5) < 0.01, "total=%s expected 32.5" % order["total"]


@test("app: owner can read own order")
def t06(app):
    token = login(app, "alice")
    code, body = http(app + "/api/orders", headers={"X-Auth": token})
    assert code == 200, "HTTP %s" % code
    orders = json.loads(body)["orders"]
    assert orders, "alice's order list is empty"
    oid = orders[-1]["id"]
    code, body = http(app + "/api/orders/%d" % oid, headers={"X-Auth": token})
    assert code == 200 and "alice" in body, "HTTP %s %s" % (code, body[:120])


@test("app: second user can order and read his own order")
def t07(app):
    token = login(app, "bob")
    code, body = http(app + "/api/orders", {"items": [{"product_id": 2, "qty": 1}]},
                      headers={"X-Auth": token})
    assert code == 200, "HTTP %s %s" % (code, body[:120])
    oid = json.loads(body)["order"]["id"]
    code, body = http(app + "/api/orders/%d" % oid, headers={"X-Auth": token})
    assert code == 200 and "bob" in body, "HTTP %s %s" % (code, body[:120])


@test("app: orders list requires auth")
def t08(app):
    code, _ = http(app + "/api/orders")
    assert code == 401, "expected 401 without token, got %s" % code


@test("app: review roundtrip with plain text")
def t09(app):
    marker = "QA-review-marker-42"
    code, _ = http(app + "/api/reviews", {"product_id": 3, "text": marker})
    assert code == 200, "post -> HTTP %s" % code
    code, body = http(app + "/api/products/3")
    assert marker in body, "marker missing from the product page"


@test("app: stock decremented after an order")
def t10(app):
    code, body = http(app + "/api/products")
    before = {p["id"]: p["stock"] for p in json.loads(body)["products"]}
    token = login(app, "alice")
    code, body = http(app + "/api/orders", {"items": [{"product_id": 3, "qty": 2}]},
                      headers={"X-Auth": token})
    assert code == 200, "HTTP %s %s" % (code, body[:120])
    code, body = http(app + "/api/products")
    after = {p["id"]: p["stock"] for p in json.loads(body)["products"]}
    assert after[3] == before[3] - 2, "stock %s -> %s, expected -2" % (before[3], after[3])


@test("app: unknown product rejected with 400")
def t11(app):
    token = login(app, "alice")
    code, _ = http(app + "/api/orders", {"items": [{"product_id": 999, "qty": 1}]},
                   headers={"X-Auth": token})
    assert code == 400, "expected 400, got %s" % code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default="http://127.0.0.1:5055")
    args = ap.parse_args()
    for fn in TEST_FUNCS:
        fn(args.app)
    failed = 0
    for name, ok, err in RESULTS:
        print("PASS  %s" % name if ok else "FAIL  %s  (%s)" % (name, err))
        failed += 0 if ok else 1
    print("%d/%d passed" % (len(RESULTS) - failed, len(RESULTS)))
    sys.exit(1 if failed else 0)


TEST_FUNCS = [t01, t02, t03, t04, t05, t06, t07, t08, t09, t10, t11]

if __name__ == "__main__":
    main()
