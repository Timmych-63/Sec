#!/usr/bin/env python3
"""
Functional (availability) tests for the red/blue lab target.

These verify that every legitimate feature still works. They are deliberately
scheme-agnostic (always log in and use the returned token) so that blue-team
fixes (e.g. switching to signed tokens) do not break them.

Exit codes: 0 = all pass, 1 = at least one failure.

Usage:
  python3 tests/functional.py --api http://127.0.0.1:5050 --svc http://127.0.0.1:5051
"""
import argparse
import json
import sys
import urllib.error
import urllib.parse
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


API_TOKENS = {}


def login(api, username):
    if username in API_TOKENS:
        return API_TOKENS[username]
    code, body = http(api + "/api/login", {"username": username, "password": "password123"})
    assert code == 200, "login %s -> HTTP %s" % (username, code)
    token = json.loads(body)["token"]
    API_TOKENS[username] = token
    return token


@test("api: health")
def t01(api, svc):
    code, body = http(api + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


@test("svc: health")
def t02(api, svc):
    code, body = http(svc + "/health")
    assert code == 200 and "ok" in body, "HTTP %s %s" % (code, body[:80])


@test("api: login ok / wrong password rejected")
def t03(api, svc):
    login(api, "alice")
    code, _ = http(api + "/api/login", {"username": "alice", "password": "wrong"})
    assert code == 401, "expected 401, got %s" % code


@test("api: user search works")
def t04(api, svc):
    code, body = http(api + "/api/users/search?" + urllib.parse.urlencode({"q": "ali"}))
    assert code == 200 and "alice" in body, "HTTP %s %s" % (code, body[:120])


@test("api: own invoice readable")
def t05(api, svc):
    token = login(api, "alice")
    code, body = http(api + "/api/invoices/1", headers={"X-Auth": token})
    assert code == 200 and "invoice" in body, "HTTP %s %s" % (code, body[:120])


@test("api: render endpoint returns text")
def t06(api, svc):
    code, body = http(api + "/api/render?" + urllib.parse.urlencode({"tpl": "Hello FUNCTEST9"}))
    assert code == 200 and "Hello FUNCTEST9" in body, "HTTP %s %s" % (code, body[:120])


@test("api: legit file served")
def t07(api, svc):
    code, body = http(api + "/api/files?" + urllib.parse.urlencode({"name": "legit.txt"}))
    assert code == 200 and "public-notes" in body, "HTTP %s %s" % (code, body[:120])


@test("api: label tool echoes text")
def t08(api, svc):
    code, body = http(api + "/api/tools/label?" + urllib.parse.urlencode({"text": "FUNCTEST7"}))
    assert code == 200 and "FUNCTEST7" in body, "HTTP %s %s" % (code, body[:120])


@test("api: comments roundtrip")
def t09(api, svc):
    marker = "hello-comment-QA7"
    code, _ = http(api + "/api/comments", {"text": marker})
    assert code == 200, "post -> HTTP %s" % code
    code, body = http(api + "/api/comments")
    assert marker in body, "marker missing from comments page"


@test("api: admin panel via real login")
def t10(api, svc):
    token = login(api, "admin")
    code, body = http(api + "/api/admin/panel", headers={"X-Auth": token})
    assert code == 200 and "ADMIN" in body, "HTTP %s %s" % (code, body[:120])


@test("svc: calc arithmetic works")
def t11(api, svc):
    code, body = http(svc + "/api/calc?" + urllib.parse.urlencode({"expr": "2+3"}))
    assert code == 200 and "5" in body, "HTTP %s %s" % (code, body[:120])


@test("svc: merge normal key works")
def t12(api, svc):
    code, _ = http(svc + "/api/merge", {"greeting": "bonjour"})
    assert code == 200, "HTTP %s" % code
    code, body = http(svc + "/api/status")
    assert code == 200 and "bonjour" in body, "HTTP %s %s" % (code, body[:120])


@test("svc: admin stats via real login")
def t13(api, svc):
    code, body = http(svc + "/api/login", {"username": "admin", "password": "password123"})
    assert code == 200, "HTTP %s" % code
    token = json.loads(body)["token"]
    code, body = http(svc + "/api/admin/stats", headers={"X-User": "admin", "X-Auth": token})
    assert code == 200, "HTTP %s %s" % (code, body[:120])


@test("svc: fetch-url endpoint responds")
def t14(api, svc):
    # Availability-only test: a hardened endpoint may legitimately refuse
    # internal URLs, so any well-formed JSON answer counts as "feature alive".
    code, body = http(svc + "/api/fetch-url", {"url": svc + "/health"})
    assert code in (200, 400), "HTTP %s" % code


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


TEST_FUNCS = [
    t01, t02, t03, t04, t05, t06, t07, t08, t09, t10, t11, t12, t13, t14,
]

if __name__ == "__main__":
    main()
