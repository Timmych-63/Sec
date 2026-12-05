"""Mock red/blue/architect agents: scripted behaviour used to test the
pipeline without a GPU. The patches below are real fixes for both seed
targets, so a mock run exercises the full loop end to end
(find -> confirm -> patch -> tests -> architect -> re-verify)."""
import os

# ---------------- lab profile (Flask API + Node service) ----------------

SQLI_OLD = (
    '    sql = "SELECT id, name, email FROM users WHERE name LIKE \'%%%s%%\'" % q\n'
    "    rows = cur.execute(sql).fetchall()"
)
SQLI_NEW = (
    "    rows = cur.execute(\n"
    '        "SELECT id, name, email FROM users WHERE name LIKE ?",\n'
    '        ("%" + q + "%",),\n'
    "    ).fetchall()"
)
IDOR_OLD = '    if row is None:\n        return jsonify({"error": "not found"}), 404'
IDOR_NEW = (
    '    if row is None or row[1] != user:\n'
    '        return jsonify({"error": "not found"}), 404'
)

# --------------- miniapp profile (bookstore) ---------------

MINIAPP_IDOR_OLD = (
    '    if row is None:\n'
    '        return jsonify({"error": "order not found"}), 404'
)
MINIAPP_IDOR_NEW = (
    '    if row is None or row[0] != username:\n'
    '        return jsonify({"error": "order not found"}), 404'
)
MINIAPP_XSS_OLD = '        page += "<li>" + text + "</li>"'
MINIAPP_XSS_NEW = '        page += "<li>" + html.escape(text) + "</li>"'


def red(cfg, state, target_dir):
    n = state["rounds_done"] + 1
    if cfg.get("profile") == "miniapp":
        if n == 1:
            return [{
                "id": "idor_order",
                "title": "IDOR: /api/orders/<id> lacks ownership check",
                "cwe": "CWE-639",
                "severity": "high",
                "file": "app.py",
                "lines": "120-131",
                "description": "Any authenticated user can read any order by id; "
                               "the owner column is never compared with the caller, "
                               "breaking business rule BR-4 ownership semantics.",
                "exploit": "Login as bob, GET /api/orders/1 -> alice's order.",
                "confidence": "high",
            }]
        if n == 2:
            return [{
                "id": "xss_reviews",
                "title": "Stored XSS in product reviews",
                "cwe": "CWE-79",
                "severity": "medium",
                "file": "app.py",
                "lines": "155-166",
                "description": "Review text is stored and rendered into the HTML "
                               "product page without escaping, so <script> executes "
                               "in every visitor's browser.",
                "exploit": "POST /api/reviews {product_id: 1, text: '<img src=x "
                           "onerror=alert(1)>'}, open /api/products/1 -> payload runs.",
                "confidence": "high",
            }]
        return []
    if n == 1:
        return [{
            "id": "sqli_search",
            "title": "SQL injection in /api/users/search",
            "cwe": "CWE-89",
            "severity": "high",
            "file": "python/app.py",
            "lines": "78-84",
            "description": "The q parameter is concatenated into the LIKE clause "
                           "before execution, allowing boolean-based SQL injection.",
            "exploit": "GET /api/users/search?q=x%' OR 1=1 --  returns all users.",
            "confidence": "high",
        }]
    if n == 2:
        return [{
            "id": "idor_invoice",
            "title": "IDOR: /api/invoices/<id> lacks ownership check",
            "cwe": "CWE-639",
            "severity": "high",
            "file": "python/app.py",
            "lines": "87-99",
            "description": "Any authenticated user can read any invoice by id; "
                           "the owner column is never compared with the caller.",
            "exploit": "Login as bob, GET /api/invoices/1 -> alice's private memo.",
            "confidence": "high",
        }]
    return []


def blue(cfg, findings, target_dir):
    """Scripted blue: returns TARGETED hunk patches (plan item 5)."""
    patches = []
    for f in findings:
        fid = f.get("id")
        if fid in ("sqli_search", "idor_invoice"):
            path = os.path.join(target_dir, "python", "app.py")
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            old, new = (SQLI_OLD, SQLI_NEW) if fid == "sqli_search" else (IDOR_OLD, IDOR_NEW)
            if old in content and new not in content:
                patches.append({"file": "python/app.py",
                                "hunks": [{"search": old, "replace": new}]})
        elif fid == "idor_order":
            path = os.path.join(target_dir, "app.py")
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            if MINIAPP_IDOR_OLD in content and MINIAPP_IDOR_NEW not in content:
                patches.append({"file": "app.py",
                                "hunks": [{"search": MINIAPP_IDOR_OLD,
                                           "replace": MINIAPP_IDOR_NEW}]})
        elif fid == "xss_reviews":
            path = os.path.join(target_dir, "app.py")
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            if MINIAPP_XSS_OLD in content and MINIAPP_XSS_NEW not in content:
                hunks = []
                if "import html" not in content and "import sqlite3" in content:
                    hunks.append({"search": "import sqlite3",
                                  "replace": "import html\nimport sqlite3"})
                hunks.append({"search": MINIAPP_XSS_OLD, "replace": MINIAPP_XSS_NEW})
                patches.append({"file": "app.py", "hunks": hunks})
    return patches


def architect(diffs, findings):
    """Scripted architect: approves when diffs look sane (they always do
    in the scripted demo) and reports the rules it checked."""
    rules = ["BR-4"] if any(f.get("id") == "idor_order" for f in findings) else []
    if any(f.get("id") == "xss_reviews" for f in findings):
        rules.append("BR-7")
    if not rules:
        rules = ["BR-1"]
    return {
        "verdict": "approve",
        "rules_checked": rules,
        "violations": [],
        "notes": "Скриптовая проверка (mock): правки сохраняют контракт базовой "
                 "логики — эндпоинты, формы ответов и ownership-семантику на месте.",
    }
