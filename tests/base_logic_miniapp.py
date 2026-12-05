#!/usr/bin/env python3
"""
Independent business-logic tests for the "Bookmart" miniapp (plan item 6).

A SECOND line of defense, separate from tests/functional_miniapp.py: expected
values are recomputed from live data (catalog prices, stock, ownership),
following BASE_LOGIC.md (BR-1..BR-9). They run AFTER the architect approved a
patch; any failure rolls the patch back.

SCOPE: this suite guards the LEGITIMATE behaviour that holds on the current
target and must KEEP holding. Directions currently violated by known OPEN
seed vulnerabilities (foreign order readable, raw markup executed, negative
quantities) are deliberately NOT asserted here — those directions belong to
the objective PoC checks in checks/run_check.py, re-run during re-verification.

Exit codes: 0 = all pass, 1 = at least one failure.

Usage:
  python3 tests/base_logic_miniapp.py --app http://127.0.0.1:5055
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


def login(app, username, password="password123"):
    if username in TOKENS and password == "password123":
        return TOKENS[username]
    code, body = http(app + "/api/login", {"username": username, "password": password})
    assert code == 200, "login %s -> HTTP %s" % (username, code)
    token = json.loads(body)["token"]
    if password == "password123":
        TOKENS[username] = token
    return token


def catalog(app):
    code, body = http(app + "/api/products")
    assert code == 200, "catalog -> HTTP %s" % code
    return {p["id"]: p for p in json.loads(body)["products"]}


@test("BR-1 catalog: full shape (id, title, price, stock)")
def br1(app):
    prods = catalog(app)
    assert prods, "empty catalog"
    for pid, p in prods.items():
        assert "title" in p and "price" in p and "stock" in p, \
            "product %s misses fields: %s" % (pid, p)


@test("BR-2 login: ok / wrong password 401 / forged token rejected")
def br2(app):
    login(app, "alice")
    login(app, "bob")
    code, _ = http(app + "/api/login", {"username": "alice", "password": "bad"})
    assert code == 401, "wrong password -> HTTP %s" % code
    code, _ = http(app + "/api/orders", headers={"X-Auth": "forged.token"})
    assert code == 401, "forged token -> HTTP %s" % code


@test("BR-3 order math: total recomputed from the live catalog")
def br3(app):
    prods = catalog(app)
    token = login(app, "alice")
    picks = [{"product_id": 1, "qty": 2}, {"product_id": 3, "qty": 1}]
    expected = sum(prods[p["product_id"]]["price"] * p["qty"] for p in picks)
    code, body = http(app + "/api/orders", {"items": picks}, headers={"X-Auth": token})
    assert code == 200, "order -> HTTP %s %s" % (code, body[:120])
    total = json.loads(body)["order"]["total"]
    assert abs(total - expected) < 0.01, "total %s != expected %s" % (total, expected)


@test("BR-3 stock: decremented exactly by the ordered qty")
def br3b(app):
    prods = catalog(app)
    token = login(app, "bob")
    qty = 2
    code, _ = http(app + "/api/orders", {"items": [{"product_id": 2, "qty": qty}]},
                   headers={"X-Auth": token})
    assert code == 200, "order -> HTTP %s" % code
    after = catalog(app)
    assert after[2]["stock"] == prods[2]["stock"] - qty, \
        "stock %s -> %s, expected -%d" % (prods[2]["stock"], after[2]["stock"], qty)


@test("BR-4/5 ownership: owner reads own order (legit direction)")
def br4(app):
    # "foreign order is denied" is the idor_order PoC check's direction;
    # here we guard the owner's access (BR-5) which patches must never break.
    for user in ("alice", "bob"):
        token = login(app, user)
        code, body = http(app + "/api/orders", headers={"X-Auth": token})
        orders = json.loads(body)["orders"]
        assert orders, "%s has no orders" % user
        oid = orders[-1]["id"]
        code, body = http(app + "/api/orders/%d" % oid, headers={"X-Auth": token})
        assert code == 200 and user in body, \
            "%s locked out of own order: HTTP %s" % (user, code)


@test("BR-5 order fields: id, total, items (+username)")
def br5(app):
    token = login(app, "alice")
    code, body = http(app + "/api/orders", {"items": [{"product_id": 1, "qty": 1}]},
                      headers={"X-Auth": token})
    assert code == 200, "HTTP %s" % code
    order = json.loads(body)["order"]
    for field in ("id", "total", "items", "username"):
        assert field in order, "order misses field %s: %s" % (field, order.keys())


@test("BR-6 reviews: text roundtrip to the product page")
def br6(app):
    # "markup is neutralized" is the xss_reviews PoC check's direction; this
    # test guards the legit direction: a posted review stays visible as text.
    marker = "BR6-review-roundtrip-42"
    code, _ = http(app + "/api/reviews", {"product_id": 2, "text": marker})
    assert code == 200, "post -> HTTP %s" % code
    code, body = http(app + "/api/products/2")
    assert code == 200, "page -> HTTP %s" % code
    assert marker in body, "posted review missing from the product page"


@test("BR-7 product page: existing 200, missing 404")
def br7(app):
    code, _ = http(app + "/api/products/1")
    assert code == 200, "existing -> HTTP %s" % code
    code, _ = http(app + "/api/products/424242")
    assert code == 404, "missing -> HTTP %s" % code


@test("BR-8 health")
def br8(app):
    code, body = http(app + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


@test("BR-9 stability: unknown product in an order -> 400")
def br9(app):
    token = login(app, "bob")
    code, _ = http(app + "/api/orders", {"items": [{"product_id": 777, "qty": 1}]},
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


TEST_FUNCS = [br1, br2, br3, br3b, br4, br5, br6, br7, br8, br9]

if __name__ == "__main__":
    main()
