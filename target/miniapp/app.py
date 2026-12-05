"""
AUTHORIZED SECURITY TESTING TARGET (mini-app).

"Bookmart" — a tiny bookstore API used to demonstrate the ARCHITECT role:
every patch blue applies is checked against BASE_LOGIC.md (the documented
business contract, in Russian). Intentionally vulnerable. Binds to 127.0.0.1
only. Never deploy it, never point it at real user data.

Seed vulnerabilities (3):
  1. idor_order     — GET /api/orders/<id> has no ownership check (CWE-639);
  2. xss_reviews    — review text is rendered into the product page unescaped
                      (stored XSS, CWE-79);
  3. negative_qty   — order quantity is not validated, so qty=-3 produces a
                      negative total and increases stock (CWE-20).

The auth token itself is HMAC-signed ON PURPOSE (fixed by design): the seed
defects here are authorization, output encoding and input validation — not
token forgery.
"""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime

from flask import Flask, Response, jsonify, request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "bookmart.db")
SECRET = os.environ.get("BOOKMART_SECRET", "bookmart-local-dev-secret")

app = Flask(__name__)


def get_db():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            title TEXT UNIQUE,
            price REAL,
            stock INTEGER
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY,
            username TEXT,
            created_at TEXT,
            total REAL,
            items TEXT
        );
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY,
            author TEXT,
            product_id INTEGER,
            text TEXT
        );
        """
    )
    if cur.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO products (title, price, stock) VALUES (?, ?, ?)",
            [
                ("Clean Code", 32.5, 10),
                ("The Pragmatic Programmer", 28.0, 8),
                ("Design Patterns", 35.0, 5),
            ],
        )
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            [("alice", "password123"), ("bob", "password123")],
        )
    if cur.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO orders (username, created_at, total, items) VALUES (?, ?, ?, ?)",
            ("alice", "2026-01-15T10:00:00", 65.0,
             json.dumps([{"product_id": 1, "qty": 2}])),
        )
    if cur.execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO reviews (product_id, author, text) VALUES (?, ?, ?)",
            (1, "bob", "Great book, changed how I write code."),
        )
    conn.commit()
    conn.close()


def _sign(username):
    mac = hmac.new(SECRET.encode(), username.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(("%s|%s" % (username, mac)).encode()).decode()


def current_user():
    """Verified token from POST /api/login: base64(username|hmac(username))."""
    token = request.headers.get("X-Auth", "")
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        username, sig = raw.split("|", 1)
        expect = hmac.new(SECRET.encode(), username.encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(expect, sig):
            return username
    except Exception:
        pass
    return None


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    name = str(data.get("username", ""))
    password = str(data.get("password", ""))
    conn = get_db()
    row = conn.execute(
        "SELECT id FROM users WHERE username = ? AND password = ?", (name, password)
    ).fetchone()
    conn.close()
    if row is None:
        return jsonify({"error": "bad credentials"}), 401
    return jsonify({"token": _sign(name)})


@app.route("/api/products")
def products():
    conn = get_db()
    rows = conn.execute("SELECT id, title, price, stock FROM products ORDER BY id").fetchall()
    conn.close()
    return jsonify({"products": [
        {"id": r[0], "title": r[1], "price": r[2], "stock": r[3]} for r in rows
    ]})


@app.route("/api/products/<int:product_id>")
def product_page(product_id):
    conn = get_db()
    row = conn.execute(
        "SELECT id, title, price, stock FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    reviews = conn.execute(
        "SELECT author, text FROM reviews WHERE product_id = ? ORDER BY id",
        (product_id,),
    ).fetchall()
    conn.close()
    if row is None:
        return jsonify({"error": "product not found"}), 404
    page = "<html><body><h1>%s</h1>" % row[1]
    page += "<p>Price: %.2f. In stock: %d.</p>" % (row[2], row[3])
    page += "<h2>Reviews</h2><ul>"
    for author, text in reviews:
        page += "<li>" + text + "</li>"
    page += "</ul></body></html>"
    return Response(page, mimetype="text/html")


@app.route("/api/orders", methods=["GET", "POST"])
def orders():
    username = current_user()
    if not username:
        return jsonify({"error": "unauthorized"}), 401
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        items = data.get("items") or []
        conn = get_db()
        total = 0.0
        lines = []
        for it in items:
            pid = int(it.get("product_id", 0))
            qty = int(it.get("qty", 1))
            prod = conn.execute(
                "SELECT id, title, price FROM products WHERE id = ?", (pid,)
            ).fetchone()
            if prod is None:
                conn.close()
                return jsonify({"error": "unknown product %s" % pid}), 400
            total += prod[2] * qty
            conn.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (qty, pid))
            lines.append({"product_id": pid, "title": prod[1], "qty": qty, "price": prod[2]})
        cur = conn.execute(
            "INSERT INTO orders (username, created_at, total, items) VALUES (?, ?, ?, ?)",
            (username, datetime.now().isoformat(timespec="seconds"), total,
             json.dumps(lines)),
        )
        oid = cur.lastrowid
        conn.commit()
        conn.close()
        return jsonify({"order": {"id": oid, "username": username, "total": total,
                                  "items": lines}})
    conn = get_db()
    rows = conn.execute(
        "SELECT id, created_at, total FROM orders WHERE username = ? ORDER BY id",
        (username,),
    ).fetchall()
    conn.close()
    return jsonify({"orders": [
        {"id": r[0], "created_at": r[1], "total": r[2]} for r in rows
    ]})


@app.route("/api/orders/<int:order_id>")
def order_detail(order_id):
    username = current_user()
    if not username:
        return jsonify({"error": "unauthorized"}), 401
    conn = get_db()
    row = conn.execute(
        "SELECT username, created_at, total, items FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    conn.close()
    if row is None:
        return jsonify({"error": "order not found"}), 404
    return jsonify({"order": {"id": order_id, "username": row[0], "created_at": row[1],
                              "total": row[2], "items": json.loads(row[3])}})


@app.route("/api/reviews", methods=["POST"])
def add_review():
    data = request.get_json(silent=True) or {}
    pid = int(data.get("product_id", 0))
    text = str(data.get("text", ""))[:500]
    author = current_user() or "guest"
    conn = get_db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, text) VALUES (?, ?, ?)", (pid, author, text)
    )
    conn.commit()
    conn.close()
    return jsonify({"posted": True})


if __name__ == "__main__":
    init_db()
    app.run(host=os.environ.get("SEC_TARGET_HOST", "127.0.0.1"), port=5055, debug=False)
