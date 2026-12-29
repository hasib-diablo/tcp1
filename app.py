import os
import sys
import re
import sqlite3
import hashlib
import hmac
import subprocess
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from functools import wraps
from urllib.parse import urlencode, urljoin
from html.parser import HTMLParser

from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

import requests
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_from_directory
from flask_socketio import SocketIO, join_room

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__, template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32).hex(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
socketio = SocketIO(app, cors_allowed_origins=[], async_mode="threading")


@app.get("/ads.txt")
def ads_txt():
    """Serve the ads.txt file from the repository root for ad-network verification."""
    return send_from_directory(BASE_DIR, "ads.txt", mimetype="text/plain")

PANEL_USER = os.environ.get("PANEL_USER", "admin")
PANEL_PASS = os.environ.get("PANEL_PASS", "")
ADMIN_PASSKEY = os.environ.get("ADMIN_PASSKEY", "")
GUILD_API_BASE = os.environ.get(
    "GUILD_API_BASE", "https://danger-guild-management-web.vercel.app"
).rstrip("/")
CREDIT_SITE_URL = os.environ.get("CREDIT_SITE_URL", "https://diablo-tcp-creadit.vercel.app").rstrip("/")
CREDIT_SHARED_SECRET = os.environ.get("TCP_CREDIT_SHARED_SECRET", "")
VPLINK_API_KEY = (os.environ.get("VPLINK_API_TOKEN") or os.environ.get("VPLINK_API_KEY") or "").strip()
VPLINK_QUICKLINK_ENDPOINT = "https://vplink.in/api"

def _vplink_short_url(destination_url):
    """Convert a destination with VPlink's documented Developers API."""
    if not VPLINK_API_KEY:
        raise RuntimeError("Set VPLINK_API_TOKEN (or VPLINK_API_KEY) in Railway Variables.")
    response = requests.get(
        VPLINK_QUICKLINK_ENDPOINT,
        params={"api": VPLINK_API_KEY, "url": destination_url},
        headers={"Accept": "application/json, text/plain, */*"},
        timeout=25,
    )
    body = (response.text or "").strip()
    if response.status_code != 200:
        raise RuntimeError(f"VPlink API HTTP {response.status_code}: {_safe_upstream_preview(body)[:180]}")
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        status = str(payload.get("status", "")).strip().lower()
        if status not in ("", "success", "ok", "true", "1"):
            raise RuntimeError(str(payload.get("message") or payload.get("error") or "VPlink API failed")[:180])
        body = str(payload.get("shortenedUrl") or payload.get("short_url") or payload.get("shortUrl")
                   or payload.get("shortened_url") or payload.get("url") or "")
    match = re.search(r"https?://vplink\.in/[A-Za-z0-9_-]+", body, re.I)
    if not match:
        raise RuntimeError("VPlink did not return a valid short URL: " + _safe_upstream_preview(body)[:150])
    short_url = match.group(0).rstrip(".,;)")
    if short_url.lower().rstrip("/").endswith("/st"):
        raise RuntimeError("VPlink returned an API endpoint, not a short link.")
    return short_url


def _safe_upstream_preview(value):
    """Keep useful upstream diagnostics without leaking configured credentials."""
    preview = str(value or "")[:500]
    for secret in (VPLINK_API_KEY, CREDIT_SHARED_SECRET):
        if secret:
            preview = preview.replace(secret, "[REDACTED]")
    return preview



user_sessions = {}
process_lock = threading.RLock()

# SQLite user store. Set USER_DB_PATH to a persistent volume path on Railway.
USER_DB_PATH = Path(os.environ.get("USER_DB_PATH", str(BASE_DIR / "users.db")))


def get_db():
    USER_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(USER_DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_user_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL
            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "credits" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN credits INTEGER NOT NULL DEFAULT 0")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS signup_ip_locks (
                ip_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS signup_device_locks (
                device_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS bot_run_windows (
                user_id INTEGER NOT NULL,
                session_name TEXT NOT NULL,
                started_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                paused_at REAL,
                PRIMARY KEY(user_id, session_name)
            )
        """)
        window_columns = {row["name"] for row in conn.execute("PRAGMA table_info(bot_run_windows)").fetchall()}
        if "paused_at" not in window_columns:
            conn.execute("ALTER TABLE bot_run_windows ADD COLUMN paused_at REAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS credit_link_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tcp_user_id INTEGER NOT NULL,
                claim_id TEXT,
                claim_url TEXT,
                vplink_url TEXT,
                status TEXT NOT NULL,
                error TEXT,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS credit_admin_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_user TEXT NOT NULL,
                target_user_id INTEGER NOT NULL,
                amount INTEGER NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tcp_bot_user_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                session_name TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS credit_activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                link_id INTEGER,
                event TEXT NOT NULL,
                status TEXT NOT NULL,
                message TEXT,
                created_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS coupons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE COLLATE NOCASE,
                credits INTEGER NOT NULL,
                max_uses INTEGER NOT NULL DEFAULT 1,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS coupon_redemptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                coupon_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                credits_awarded INTEGER NOT NULL,
                redeemed_at TEXT NOT NULL,
                UNIQUE(coupon_id, user_id),
                FOREIGN KEY(coupon_id) REFERENCES coupons(id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        coupon_columns = {row["name"] for row in conn.execute("PRAGMA table_info(coupons)").fetchall()}
        for column, definition in {
            "source": "TEXT NOT NULL DEFAULT 'manual'",
            "destination_url": "TEXT",
            "short_url": "TEXT",
            "assigned_to": "INTEGER",
            "task_id": "TEXT",
            "used_by": "INTEGER",
            "used_at": "TEXT",
        }.items():
            if column not in coupon_columns:
                conn.execute(f"ALTER TABLE coupons ADD COLUMN {column} {definition}")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS coupon_task_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                coupon_id INTEGER NOT NULL UNIQUE,
                coupon_code TEXT NOT NULL UNIQUE COLLATE NOCASE,
                destination_url TEXT NOT NULL,
                short_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'available',
                assigned_to INTEGER,
                task_id TEXT,
                created_at TEXT NOT NULL,
                assigned_at TEXT,
                completed_at TEXT,
                redeemed_at TEXT,
                FOREIGN KEY(coupon_id) REFERENCES coupons(id),
                FOREIGN KEY(assigned_to) REFERENCES users(id)
            )
        """)
        # Preserve the existing PANEL_USER/PANEL_PASS setup as the first admin.
        if PANEL_USER and PANEL_PASS:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (PANEL_USER,)
            ).fetchone()
            if not existing:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)",
                    (PANEL_USER, generate_password_hash(PANEL_PASS), datetime.now(timezone.utc).isoformat())
                )


init_user_db()


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


def api_login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return jsonify(status="error", message="Login required"), 401
        return fn(*args, **kwargs)
    return wrapped


def admin_allowed(data):
    supplied = str((data or {}).get("passkey", ""))
    return bool(session.get("is_admin")) or (
        bool(ADMIN_PASSKEY) and supplied == ADMIN_PASSKEY
    )


def safe_project_file(name):
    candidate = (BASE_DIR / str(name or "")).resolve()
    if candidate == BASE_DIR or BASE_DIR not in candidate.parents:
        raise ValueError("Invalid file path")
    relative = candidate.relative_to(BASE_DIR)
    if "private_users" in relative.parts or candidate.name == "bot.txt" or candidate.name.startswith(".env"):
        raise ValueError("Private credential files are not accessible from the panel")
    if not candidate.is_file():
        raise FileNotFoundError("File not found")
    return candidate


def private_bot_config(user_id, session_name, uid, password):
    session_hash = hashlib.sha256(str(session_name).encode("utf-8")).hexdigest()[:16]
    folder = BASE_DIR / "private_users" / str(int(user_id)) / session_hash
    folder.mkdir(parents=True, exist_ok=True)
    try:
        folder.chmod(0o700)
    except OSError:
        pass
    config = folder / "bot.txt"
    temp = folder / ".bot.txt.tmp"
    temp.write_text("bot_uid=" + uid + "\nbot_password=" + password + "\n", encoding="utf-8")
    try:
        temp.chmod(0o600)
    except OSError:
        pass
    temp.replace(config)
    try:
        config.chmod(0o600)
    except OSError:
        pass
    return config


def emit_log(name, line, user_id=None):
    message = line.rstrip()
    payload = {"data": message, "msg": message, "user": name, "user_id": user_id}
    if user_id is not None:
        socketio.emit("new_log", payload, room="user_" + str(int(user_id)))
    socketio.emit("new_log", payload, room="admins")
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO tcp_bot_user_logs (user_id, session_name, message, created_at) VALUES (?, ?, ?, ?)",
                (user_id, name, message[:4000], datetime.now(timezone.utc).isoformat()),
            )
    except Exception:
        app.logger.exception("Could not persist TCP bot log")


def stream_logs(proc, name, user_id):
    try:
        for line in iter(proc.stdout.readline, ""):
            if line:
                emit_log(name, line, user_id)
    finally:
        if proc.stdout:
            proc.stdout.close()
        with process_lock:
            session_key = (int(user_id), name)
            current = user_sessions.get(session_key)
            if current and current.get("proc") is proc:
                user_sessions.pop(session_key, None)


@app.get("/login")
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))
    return render_template("login.html")


@app.get("/register")
def register():
    if session.get("logged_in"):
        return redirect(url_for("index"))
    return render_template("register.html")


@app.post("/api/register")
def register_auth():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username):
        return jsonify(status="error", message="Username must be 3–24 characters (letters, numbers, dot, _ or -)."), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify(status="error", message="Password must be 8–128 characters."), 400

    # Device fingerprint is generated by the registration page and checked server-side.
    # This raises the cost of repeat signups, but browser fingerprints are not hardware IDs
    # and may vary across browsers or be spoofed.
    device_fingerprint = str(data.get("device_fingerprint") or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", device_fingerprint):
        return jsonify(status="error", code="DEVICE_CHECK_REQUIRED",
                       message="Device verification failed. Refresh the page and try again."), 400

    device_hash_key = (
        os.environ.get("SIGNUP_DEVICE_HASH_KEY")
        or os.environ.get("SECRET_KEY")
        or "tcp-bot-device-lock-v1"
    )
    device_hash = hmac.new(
        device_hash_key.encode("utf-8"),
        device_fingerprint.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    # One registration per device fingerprint and public IP.
    client_ip = (request.remote_addr or "").strip()
    if not client_ip:
        return jsonify(status="error", message="Unable to verify this connection. Please try again."), 400
    ip_hash_key = (
        os.environ.get("SIGNUP_IP_HASH_KEY")
        or os.environ.get("SECRET_KEY")
        or "tcp-bot-signup-ip-lock-v1"
    )
    ip_hash = hmac.new(
        ip_hash_key.encode("utf-8"),
        client_ip.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        with get_db() as conn:
            if conn.execute("SELECT 1 FROM signup_device_locks WHERE device_hash=?", (device_hash,)).fetchone():
                return jsonify(
                    status="error",
                    code="DEVICE_ALREADY_REGISTERED",
                    message="This device already has an account. Please log in or contact an admin."
                ), 409
            if conn.execute("SELECT 1 FROM signup_ip_locks WHERE ip_hash=?", (ip_hash,)).fetchone():
                return jsonify(
                    status="error",
                    code="ACCOUNT_ALREADY_EXISTS",
                    message="You already have an account. Please log in instead of creating another one."
                ), 409
            if conn.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone():
                return jsonify(status="error", message="That username is already taken."), 409
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at, credits) VALUES (?, ?, 'user', ?, 4)",
                (username, generate_password_hash(password), created_at)
            )
            conn.execute(
                "INSERT INTO signup_ip_locks (ip_hash, user_id, created_at) VALUES (?, ?, ?)",
                (ip_hash, cursor.lastrowid, created_at)
            )
            conn.execute(
                "INSERT INTO signup_device_locks (device_hash, user_id, created_at) VALUES (?, ?, ?)",
                (device_hash, cursor.lastrowid, created_at)
            )
    except sqlite3.IntegrityError:
        return jsonify(
            status="error",
            code="ACCOUNT_ALREADY_EXISTS",
            message="You already have an account. Please log in instead of creating another one."
        ), 409
    return jsonify(status="success", message="Account created. 4 welcome credits have been added.", credits=4), 201

@app.post("/api/login_auth")
def login_auth():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    with get_db() as conn:
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(status="error", message="Incorrect username or password."), 401
    session.clear()
    session["logged_in"] = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["is_admin"] = user["role"] == "admin"
    return jsonify(status="success", username=user["username"])


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(status="success")


@app.get("/")
@login_required
def index():
    return render_template("index.html")


@app.get("/admin-login")
def admin_login_page():
    if session.get("is_admin"):
        return render_template("admin.html")
    return render_template("admin_login.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok")

@app.get("/api/me")
@api_login_required
def current_user():
    with get_db() as conn:
        row = conn.execute("SELECT username, credits FROM users WHERE id = ?", (session.get("user_id"),)).fetchone()
    if not row:
        session.clear()
        return jsonify(status="error", message="User not found"), 404
    return jsonify(status="success", username=row["username"], credits=int(row["credits"] or 0))


def _credit_activity(event, status, message="", link_id=None):
    created_at = datetime.now(timezone.utc).isoformat()
    safe_message = _safe_upstream_preview(message)[:500]
    with get_db() as conn:
        conn.execute(
            "INSERT INTO credit_activity_logs (link_id, event, status, message, created_at) VALUES (?, ?, ?, ?, ?)",
            (link_id, str(event)[:80], str(status)[:30], safe_message, created_at),
        )
    app.logger.info("CREDIT_ACTIVITY event=%s status=%s link_id=%s message=%s",
                    event, status, link_id, safe_message)


def _create_claim_for_user(tcp_user_id):
    """Create a credit claim only; VPLINK conversion is a separate admin action."""
    created_at = datetime.now(timezone.utc).isoformat()
    claim_id = None
    claim_url = None
    try:
        response = requests.post(
            CREDIT_SITE_URL + "/api/claim/create",
            json={"tcpUserId": int(tcp_user_id)},
            headers={"X-TCP-Credit-Secret": CREDIT_SHARED_SECRET},
            timeout=15,
        )
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        if not response.ok or not isinstance(payload, dict) or not payload.get("ok") or not payload.get("url"):
            raise RuntimeError("Credit claim service rejected the request.")
        claim_id = str(payload.get("claimId") or "")
        claim_url = str(payload["url"])
        status = "PENDING_VPLINK"
        error = None
    except Exception as exc:
        status = "FAILED"
        error = _safe_upstream_preview(exc)[:300]
        app.logger.warning("Credit claim creation failed for user_id=%s: %s", tcp_user_id, error)
    with get_db() as conn:
        cursor = conn.execute(
            """INSERT INTO credit_link_logs
               (tcp_user_id, claim_id, claim_url, vplink_url, status, error, created_at)
               VALUES (?, ?, ?, NULL, ?, ?, ?)""",
            (int(tcp_user_id), claim_id, claim_url, status, error, created_at),
        )
        link_id = cursor.lastrowid
    _credit_activity("CLAIM_GENERATE", "SUCCESS" if claim_url else "FAILED",
                     "Claim link created" if claim_url else (error or "Claim creation failed"), link_id)
    return {"status": "success" if claim_url else "failed", "id": link_id,
            "claimId": claim_id, "claimUrl": claim_url, "error": error}


@app.post("/api/admin/credit")
@api_login_required
def admin_credit_management():
    data = request.get_json(silent=True) or {}
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    action = str(data.get("action") or "overview").lower()

    if action == "overview":
        with get_db() as conn:
            users = conn.execute(
                "SELECT id, username, role, credits, created_at FROM users ORDER BY id DESC"
            ).fetchall()
            links = conn.execute(
                """SELECT l.id, l.tcp_user_id, u.username, l.claim_id, l.claim_url,
                          l.vplink_url, l.status, l.error, l.created_at
                   FROM credit_link_logs l LEFT JOIN users u ON u.id=l.tcp_user_id
                   ORDER BY l.id DESC LIMIT 100"""
            ).fetchall()
            audits = conn.execute(
                """SELECT a.id, a.admin_user, a.target_user_id, u.username,
                          a.amount, a.note, a.created_at
                   FROM credit_admin_audit a LEFT JOIN users u ON u.id=a.target_user_id
                   ORDER BY a.id DESC LIMIT 100"""
            ).fetchall()
            activity = conn.execute(
                "SELECT id, link_id, event, status, message, created_at FROM credit_activity_logs ORDER BY id DESC LIMIT 100"
            ).fetchall()
            coupons = conn.execute(
                """SELECT c.id, c.code, c.credits, c.max_uses, c.active, c.created_at,
                          c.source, c.destination_url, c.short_url, c.assigned_to, c.used_by,
                          COUNT(r.id) AS used_count,
                          GROUP_CONCAT(u.username, ', ') AS redeemed_by
                   FROM coupons c
                   LEFT JOIN coupon_redemptions r ON r.coupon_id=c.id
                   LEFT JOIN users u ON u.id=r.user_id
                   GROUP BY c.id ORDER BY c.id DESC"""
            ).fetchall()
        return jsonify(
            status="success",
            vplink={"configured": bool(VPLINK_API_KEY), "mode": "automatic" if VPLINK_API_KEY else "needs_api_token", "auto_available": bool(VPLINK_API_KEY)},
            credit_service={"configured": bool(CREDIT_SHARED_SECRET), "site": CREDIT_SITE_URL},
            users=[dict(row) for row in users],
            links=[dict(row) for row in links],
            audits=[dict(row) for row in audits],
            activity=[dict(row) for row in activity],
            coupons=[dict(row) for row in coupons],
        )

    if action in ("generate_coupons", "import_coupons"):
        if not VPLINK_API_KEY:
            return jsonify(status="error", message="VPLINK_API_TOKEN (or VPLINK_API_KEY) is missing from Railway Variables."), 503
        try:
            credits = int(data.get("credits", 4))
            count = int(data.get("count", 1)) if action == "generate_coupons" else 0
        except (TypeError, ValueError):
            return jsonify(status="error", message="Enter a valid credit amount and quantity."), 400
        if not 1 <= credits <= 100000:
            return jsonify(status="error", message="Credits must be between 1 and 100000."), 400
        generated, failures, duplicates, invalid = [], [], [], []
        now = datetime.now(timezone.utc).isoformat()
        with get_db() as conn:
            if action == "generate_coupons":
                if not 1 <= count <= 20:
                    return jsonify(status="error", message="Quantity must be between 1 and 20."), 400
                for _ in range(count):
                    code = ""
                    for _attempt in range(10):
                        candidate = "DIABLO-" + os.urandom(4).hex().upper()
                        if not conn.execute("SELECT 1 FROM coupons WHERE code=?", (candidate,)).fetchone():
                            code = candidate
                            break
                    if not code:
                        failures.append({"error": "Could not create a unique coupon code"})
                        continue
                    destination = "https://" + code + ".com"
                    try:
                        short_url = _vplink_short_url(destination)
                        cur = conn.execute(
                            """INSERT INTO coupons
                               (code, credits, max_uses, active, created_at, source, destination_url, short_url)
                               VALUES (?, ?, 1, 1, ?, 'vplink_coupon', ?, ?)""",
                            (code, credits, now, destination, short_url)
                        )
                        conn.execute(
                            """INSERT INTO coupon_task_links
                               (coupon_id, coupon_code, destination_url, short_url, status, created_at)
                               VALUES (?, ?, ?, ?, 'available', ?)""",
                            (cur.lastrowid, code, destination, short_url, now)
                        )
                        generated.append({"code": code, "destination_url": destination, "short_url": short_url, "credits": credits})
                    except Exception as exc:
                        failures.append({"code": code, "error": _safe_upstream_preview(exc)[:180]})
            else:
                raw_lines = str(data.get("codes") or "").splitlines()
                if not raw_lines or len(raw_lines) > 2000:
                    return jsonify(status="error", message="Paste 1–2000 coupon codes, one per line."), 400
                for raw in raw_lines:
                    raw = raw.strip()
                    if not raw:
                        continue
                    code = _normalize_coupon_input(raw)
                    if not code:
                        invalid.append(raw[:120])
                        continue
                    if conn.execute("SELECT 1 FROM coupons WHERE code=?", (code,)).fetchone():
                        duplicates.append(code)
                        continue
                    destination = "https://" + code + ".com"
                    try:
                        short_url = _vplink_short_url(destination)
                        cur = conn.execute(
                            """INSERT INTO coupons
                               (code, credits, max_uses, active, created_at, source, destination_url, short_url)
                               VALUES (?, ?, 1, 1, ?, 'vplink_coupon', ?, ?)""",
                            (code, credits, now, destination, short_url)
                        )
                        conn.execute(
                            """INSERT INTO coupon_task_links
                               (coupon_id, coupon_code, destination_url, short_url, status, created_at)
                               VALUES (?, ?, ?, ?, 'available', ?)""",
                            (cur.lastrowid, code, destination, short_url, now)
                        )
                        generated.append({"code": code, "destination_url": destination, "short_url": short_url, "credits": credits})
                    except Exception as exc:
                        failures.append({"code": code, "error": _safe_upstream_preview(exc)[:180]})
        _credit_activity("COUPON_AUTO_CREATE", "SUCCESS" if generated else "FAILED",
                         f"{len(generated)} coupon(s) converted through VPlink; {len(failures)} failed.")
        import_ok = bool(generated) or (action == "import_coupons" and not failures and not invalid)
        return jsonify(status="success" if import_ok else "error",
                       message=f"{len(generated)} coupon(s) created and added to Task Pool.",
                       generated=generated, added=len(generated), failed=failures,
                       duplicates=duplicates, invalid=invalid), (200 if import_ok else 502)

    if action == "create_coupon":
        code = str(data.get("code") or "").replace(" ", "").upper()
        try:
            credits = int(data.get("credits"))
            max_uses = int(data.get("max_uses", 1))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Enter valid credit amount and maximum uses."), 400
        if not re.fullmatch(r"[A-Z0-9_-]{4,32}", code):
            return jsonify(status="error", message="Coupon code must be 4–32 characters (A-Z, 0-9, _ or -)."), 400
        if not (1 <= credits <= 100000 and 1 <= max_uses <= 100000):
            return jsonify(status="error", message="Credits and maximum uses must be between 1 and 100000."), 400
        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO coupons (code, credits, max_uses, active, created_at) VALUES (?, ?, ?, 1, ?)",
                    (code, credits, max_uses, datetime.now(timezone.utc).isoformat()),
                )
        except sqlite3.IntegrityError:
            return jsonify(status="error", message="That coupon code already exists."), 409
        _credit_activity("COUPON_CREATE", "SUCCESS", f"Coupon {code} created for {credits} credits; max uses {max_uses}.")
        return jsonify(status="success", message=f"Coupon {code} created.", code=code)

    if action == "edit_coupon":
        try:
            coupon_id = int(data.get("coupon_id"))
            credits = int(data.get("credits"))
            max_uses = int(data.get("max_uses"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Enter valid coupon, credit amount and usage limit."), 400
        if not (1 <= credits <= 100000 and 1 <= max_uses <= 100000):
            return jsonify(status="error", message="Credits and maximum uses must be between 1 and 100000."), 400
        with get_db() as conn:
            coupon = conn.execute("SELECT id, code FROM coupons WHERE id=?", (coupon_id,)).fetchone()
            if not coupon:
                return jsonify(status="error", message="Coupon not found."), 404
            used = conn.execute("SELECT COUNT(*) AS n FROM coupon_redemptions WHERE coupon_id=?", (coupon_id,)).fetchone()["n"]
            if max_uses < used:
                return jsonify(status="error", message=f"Usage limit cannot be lower than the {used} completed redemption(s)."), 400
            conn.execute("UPDATE coupons SET credits=?, max_uses=? WHERE id=?", (credits, max_uses, coupon_id))
        _credit_activity("COUPON_EDIT", "SUCCESS", f"Coupon {coupon['code']} updated: {credits} credits; max uses {max_uses}.")
        return jsonify(status="success", message="Coupon updated.")

    if action == "toggle_coupon":
        try:
            coupon_id = int(data.get("coupon_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Invalid coupon."), 400
        with get_db() as conn:
            coupon = conn.execute("SELECT id, code, active FROM coupons WHERE id=?", (coupon_id,)).fetchone()
            if not coupon:
                return jsonify(status="error", message="Coupon not found."), 404
            new_active = 0 if coupon["active"] else 1
            conn.execute("UPDATE coupons SET active=? WHERE id=?", (new_active, coupon_id))
        _credit_activity("COUPON_STATUS", "SUCCESS", f"Coupon {coupon['code']} {'enabled' if new_active else 'disabled'}.")
        return jsonify(status="success", message="Coupon " + ("enabled." if new_active else "disabled."))

    if action == "delete_coupon":
        try:
            coupon_id = int(data.get("coupon_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Invalid coupon."), 400
        with get_db() as conn:
            coupon = conn.execute("SELECT id, code FROM coupons WHERE id=?", (coupon_id,)).fetchone()
            if not coupon:
                return jsonify(status="error", message="Coupon not found."), 404
            used = conn.execute("SELECT COUNT(*) AS n FROM coupon_redemptions WHERE coupon_id=?", (coupon_id,)).fetchone()["n"]
            if used:
                return jsonify(status="error", message="This coupon has redemptions. Disable it instead of deleting it."), 409
            conn.execute("DELETE FROM coupon_task_links WHERE coupon_id=?", (coupon_id,))
            conn.execute("DELETE FROM coupons WHERE id=?", (coupon_id,))
        _credit_activity("COUPON_DELETE", "SUCCESS", f"Unused coupon {coupon['code']} deleted.")
        return jsonify(status="success", message="Unused coupon deleted.")

    if action == "grant":
        try:
            target_id = int(data.get("user_id"))
            amount = int(data.get("amount"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Valid user ID and credit amount are required."), 400
        if target_id <= 0 or amount <= 0 or amount > 100000:
            return jsonify(status="error", message="Credit amount must be between 1 and 100000."), 400
        note = str(data.get("note") or "").strip()[:200]
        admin_name = str(session.get("username") or "admin")
        with get_db() as conn:
            target = conn.execute("SELECT id, username FROM users WHERE id=?", (target_id,)).fetchone()
            if not target:
                return jsonify(status="error", message="User not found."), 404
            conn.execute("UPDATE users SET credits = credits + ? WHERE id=?", (amount, target_id))
            conn.execute(
                """INSERT INTO credit_admin_audit
                   (admin_user, target_user_id, amount, note, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (admin_name, target_id, amount, note, datetime.now(timezone.utc).isoformat()),
            )
            updated = conn.execute("SELECT credits FROM users WHERE id=?", (target_id,)).fetchone()
        return jsonify(status="success", message=f"Added {amount} credits to {target['username']}.",
                       username=target["username"], credits=int(updated["credits"]))

    if action in ("adjust", "reset_password", "delete_user"):
        try:
            target_id = int(data.get("user_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Select a valid user."), 400
        with get_db() as conn:
            target = conn.execute("SELECT id, username, role FROM users WHERE id=?", (target_id,)).fetchone()
            if not target:
                return jsonify(status="error", message="User not found."), 404
            if target["role"] == "admin":
                return jsonify(status="error", message="Admin accounts cannot be changed or deleted here."), 403
            if action == "adjust":
                try:
                    amount = int(data.get("amount"))
                except (TypeError, ValueError):
                    return jsonify(status="error", message="Enter a valid credit amount."), 400
                if amount == 0 or abs(amount) > 100000:
                    return jsonify(status="error", message="Adjustment must be between -100000 and 100000, excluding zero."), 400
                current = conn.execute("SELECT credits FROM users WHERE id=?", (target_id,)).fetchone()["credits"]
                if int(current or 0) + amount < 0:
                    return jsonify(status="error", message="This adjustment would make the balance negative."), 400
                conn.execute("UPDATE users SET credits=credits+? WHERE id=?", (amount, target_id))
                conn.execute(
                    "INSERT INTO credit_admin_audit (admin_user,target_user_id,amount,note,created_at) VALUES (?,?,?,?,?)",
                    (str(session.get("username") or "admin"), target_id, amount, "Admin balance adjustment", datetime.now(timezone.utc).isoformat())
                )
                updated = conn.execute("SELECT credits FROM users WHERE id=?", (target_id,)).fetchone()["credits"]
                _credit_activity("USER_CREDIT_ADJUST", "SUCCESS", f"{amount:+d} credits applied to {target['username']}.")
                return jsonify(status="success", message=f"{amount:+d} credits applied to {target['username']}.", credits=int(updated))
            if action == "reset_password":
                new_password = str(data.get("new_password") or "")
                if len(new_password) < 8 or len(new_password) > 128:
                    return jsonify(status="error", message="Password must be 8–128 characters."), 400
                conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), target_id))
                _credit_activity("USER_PASSWORD_RESET", "SUCCESS", f"Admin reset password for {target['username']}.")
                return jsonify(status="success", message=f"Password updated for {target['username']}.")
            # Removing a user also releases both registration locks.
            conn.execute("DELETE FROM signup_ip_locks WHERE user_id=?", (target_id,))
            conn.execute("DELETE FROM signup_device_locks WHERE user_id=?", (target_id,))
            conn.execute("DELETE FROM bot_run_windows WHERE user_id=?", (target_id,))
            conn.execute("DELETE FROM users WHERE id=?", (target_id,))
        _credit_activity("USER_DELETE", "SUCCESS", f"Admin deleted user {target['username']} (#{target_id}).")
        return jsonify(status="success", message=f"User {target['username']} deleted.")

    if action == "generate":
        if not CREDIT_SHARED_SECRET:
            return jsonify(status="error", message="Credit service secret is not configured."), 503
        try:
            target_id = int(data.get("user_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Select a valid user."), 400
        with get_db() as conn:
            target = conn.execute("SELECT id, username FROM users WHERE id=?", (target_id,)).fetchone()
        if not target:
            return jsonify(status="error", message="User not found."), 404
        result = _create_claim_for_user(target_id)
        if result["status"] != "success":
            return jsonify(status="error", message=result["error"] or "Claim generation failed.",
                           claimId=result["claimId"]), 502
        return jsonify(status="success", linkId=result["id"], username=target["username"],
                       claimId=result["claimId"], claimUrl=result["claimUrl"],
                       message="Claim created. Convert it manually in VPLINK, then save the short URL here.")

    if action == "save_conversion":
        try:
            link_id = int(data.get("link_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Select a valid claim link."), 400
        short_url = str(data.get("vplink_url") or "").strip()
        from urllib.parse import urlparse
        parsed = urlparse(short_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return jsonify(status="error", message="Enter the full VPLINK short URL (https://...)."), 400
        with get_db() as conn:
            link = conn.execute("SELECT id FROM credit_link_logs WHERE id=?", (link_id,)).fetchone()
            if not link:
                return jsonify(status="error", message="Claim link not found."), 404
            conn.execute("UPDATE credit_link_logs SET vplink_url=?, status='CONVERTED', error=NULL WHERE id=?",
                         (short_url, link_id))
        _credit_activity("VPLINK_MANUAL_CONVERT", "SUCCESS", "Admin saved converted URL: " + short_url, link_id)
        return jsonify(status="success", message="VPLINK URL saved.", url=short_url)

    if action == "auto_convert":
        _credit_activity("VPLINK_AUTO_CONVERT", "BLOCKED",
                         "Automatic conversion is disabled until the official VPLINK API details are configured.")
        return jsonify(status="error",
                       message="Auto Convert is not active yet: official VPLINK API endpoint/documentation is required."), 503


    return jsonify(status="error", message="Unknown credit action."), 400


def _normalize_coupon_input(value):
    raw = str(value or "").strip()
    if not raw:
        return ""
    has_scheme = bool(re.match(r"^https?://", raw, re.I))
    candidate = re.sub(r"^https?://", "", raw, flags=re.I) if has_scheme else raw
    candidate = candidate.rstrip("/")
    domain = re.fullmatch(r"([A-Z0-9_-]{4,64})\.com", candidate, re.I)
    if domain:
        return domain.group(1).upper()
    # A URL must include the exact .com suffix; only a bare code may omit it.
    if has_scheme or "://" in candidate or "/" in candidate or "." in candidate:
        return ""
    code = candidate.upper()
    return code if re.fullmatch(r"[A-Z0-9_-]{4,64}", code) else ""


@app.post("/api/coupon/redeem")
@api_login_required
def redeem_coupon():
    data = request.get_json(silent=True) or {}
    code = _normalize_coupon_input(data.get("code"))
    if not code:
        return jsonify(status="error", message="Enter a valid coupon code or the exact https://CODE.com URL."), 400
    user_id = int(session["user_id"])
    try:
        with get_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            coupon = conn.execute(
                "SELECT id, code, credits, max_uses, active FROM coupons WHERE code=? COLLATE NOCASE",
                (code,),
            ).fetchone()
            if not coupon:
                return jsonify(status="error", message="Invalid coupon code."), 404
            if not coupon["active"]:
                return jsonify(status="error", message="This coupon is disabled."), 400
            full_coupon = conn.execute("SELECT assigned_to, source FROM coupons WHERE id=?", (coupon["id"],)).fetchone()
            if full_coupon["assigned_to"] is not None and int(full_coupon["assigned_to"]) != user_id:
                return jsonify(status="error", message="This coupon is assigned to another user."), 403
            already = conn.execute(
                "SELECT id FROM coupon_redemptions WHERE coupon_id=? AND user_id=?",
                (coupon["id"], user_id),
            ).fetchone()
            if already:
                return jsonify(status="error", message="You have already redeemed this coupon."), 409
            used = conn.execute(
                "SELECT COUNT(*) AS n FROM coupon_redemptions WHERE coupon_id=?",
                (coupon["id"],),
            ).fetchone()["n"]
            if used >= coupon["max_uses"]:
                return jsonify(status="error", message="This coupon has already been fully used."), 409
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO coupon_redemptions (coupon_id, user_id, credits_awarded, redeemed_at) VALUES (?, ?, ?, ?)",
                (coupon["id"], user_id, coupon["credits"], now),
            )
            conn.execute("UPDATE users SET credits=credits+? WHERE id=?", (coupon["credits"], user_id))
            conn.execute("UPDATE coupons SET used_by=?, used_at=? WHERE id=?", (user_id, now, coupon["id"]))
            conn.execute("UPDATE coupon_task_links SET status='redeemed', redeemed_at=? WHERE coupon_id=?", (now, coupon["id"]))
            updated = conn.execute("SELECT credits FROM users WHERE id=?", (user_id,)).fetchone()
    except sqlite3.IntegrityError:
        return jsonify(status="error", message="This coupon has already been redeemed by this account."), 409
    _credit_activity("COUPON_REDEEM", "SUCCESS", f"Coupon {coupon['code']} redeemed by user_id={user_id}; +{coupon['credits']} credits.")
    return jsonify(status="success", message=f"Coupon redeemed! {coupon['credits']} credits added.",
                   awarded=int(coupon["credits"]), credits=int(updated["credits"]))


@app.get("/api/task/current")
@api_login_required
def current_coupon_task():
    user_id = int(session["user_id"])
    with get_db() as conn:
        row = conn.execute(
            """SELECT t.id, t.task_id, t.short_url, t.status, t.coupon_code, t.created_at,
                      c.credits
               FROM coupon_task_links t JOIN coupons c ON c.id=t.coupon_id
               WHERE t.assigned_to=? AND t.status IN ('assigned','completed')
               ORDER BY t.id DESC LIMIT 1""", (user_id,)
        ).fetchone()
    if not row:
        return jsonify(status="success", task=None)
    task = dict(row)
    if task["status"] != "completed":
        task.pop("coupon_code", None)
        task.pop("credits", None)
    return jsonify(status="success", task=task)


@app.post("/api/task/get")
@api_login_required
def get_coupon_task():
    user_id = int(session["user_id"])
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            """SELECT id, task_id, short_url, status, coupon_code FROM coupon_task_links
               WHERE assigned_to=? AND status IN ('assigned','completed') ORDER BY id DESC LIMIT 1""",
            (user_id,)
        ).fetchone()
        if existing:
            task = dict(existing)
            if task["status"] != "completed":
                task.pop("coupon_code", None)
            return jsonify(status="success", task=task, reused=True)
        row = conn.execute(
            """SELECT id, coupon_id, coupon_code, short_url FROM coupon_task_links
               WHERE status='available' ORDER BY id ASC LIMIT 1"""
        ).fetchone()
        if not row:
            return jsonify(status="error", message="No task available right now. Please try again later."), 404
        task_id = os.urandom(12).hex()
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """UPDATE coupon_task_links SET status='assigned', assigned_to=?, task_id=?, assigned_at=?
               WHERE id=? AND status='available'""", (user_id, task_id, now, row["id"])
        )
        task = {"id": row["id"], "task_id": task_id, "short_url": row["short_url"], "status": "assigned"}
    _credit_activity("TASK_ASSIGN", "SUCCESS", f"Task {task_id} assigned to user_id={user_id}.")
    return jsonify(status="success", task=task)


@app.get("/api/admin/task-links")
@api_login_required
def admin_task_links():
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    with get_db() as conn:
        rows = conn.execute(
            """SELECT t.id, t.task_id, t.coupon_code, t.destination_url, t.short_url,
                      t.status, t.assigned_at, t.completed_at, t.redeemed_at,
                      u.username, c.credits
               FROM coupon_task_links t JOIN coupons c ON c.id=t.coupon_id
               LEFT JOIN users u ON u.id=t.assigned_to ORDER BY t.id DESC LIMIT 500"""
        ).fetchall()
    return jsonify(status="success", links=[dict(r) for r in rows])


@app.post("/api/admin/task-approve")
@api_login_required
def admin_approve_task():
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    data = request.get_json(silent=True) or {}
    try:
        link_id = int(data.get("link_id"))
    except (TypeError, ValueError):
        return jsonify(status="error", message="Invalid task."), 400
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        task = conn.execute(
            """SELECT t.id, t.coupon_id, t.coupon_code, t.task_id, t.assigned_to, t.status, u.username
               FROM coupon_task_links t LEFT JOIN users u ON u.id=t.assigned_to WHERE t.id=?""",
            (link_id,)
        ).fetchone()
        if not task or task["status"] != "assigned" or not task["assigned_to"]:
            return jsonify(status="error", message="Task is not waiting for approval."), 409
        conn.execute(
            "UPDATE coupon_task_links SET status='completed', completed_at=? WHERE id=?",
            (now, link_id)
        )
        conn.execute(
            "UPDATE coupons SET assigned_to=?, task_id=? WHERE id=?",
            (task["assigned_to"], task["task_id"], task["coupon_id"])
        )
    _credit_activity("TASK_APPROVE", "SUCCESS", f"Approved task {task['task_id']} for {task['username']}; coupon {task['coupon_code']} unlocked.")
    return jsonify(status="success", message=f"Task approved for {task['username']}. Coupon {task['coupon_code']} is now available to redeem.", coupon=task["coupon_code"])


@app.post("/api/credit-link")
@api_login_required
def create_credit_link():
    if not CREDIT_SHARED_SECRET:
        return jsonify(status="error", message="Credit link is not configured on the server."), 503
    result = _create_claim_for_user(int(session["user_id"]))
    if result["status"] != "success":
        return jsonify(status="error", message=result["error"] or "Credit link generation failed.",
                       claimId=result["claimId"]), 502
    return jsonify(status="success", url=result["claimUrl"], claimId=result["claimId"],
                    message="Claim link created. VPLINK conversion is admin-managed.")




@app.get("/api/proxy_guild")
@api_login_required
def proxy_guild():
    action = request.args.get("type", "")
    routes = {
        "info": "/guild",
        "join": "/join",
        "members": "/members",
        "leave": "/leave",
        "search": "/search",
    }
    if action not in routes:
        return jsonify(success=False, error="Unsupported action"), 400

    params = {}
    # The current join endpoint expects guild_id, uid and password only.
    keys = ("guild_id", "uid", "password") if action == "join" else (
        "guild_id", "region", "uid", "password"
    )
    for key in keys:
        value = request.args.get(key)
        if value:
            params[key] = value
    if action == "search":
        params["name"] = request.args.get("guild_id", "")
    try:
        response = requests.get(
            GUILD_API_BASE + routes[action], params=params, timeout=20
        )
        response.raise_for_status()
        try:
            return jsonify(response.json()), response.status_code
        except ValueError:
            return jsonify(success=False, error="Upstream returned invalid JSON"), 502
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else 502
        app.logger.warning("Guild service rejected action=%s with HTTP %s", action, status_code)
        if status_code in (400, 422):
            return jsonify(
                success=False,
                error_code="GUILD_REQUIREMENTS_NOT_MET",
                message="Could not complete the guild request. Please check the account details, guild ID, region, and guild requirements."
            ), 400
        if status_code in (401, 403):
            return jsonify(
                success=False,
                error_code="ACCOUNT_AUTH_FAILED",
                message="The game account could not be verified. Please check the UID and password."
            ), 400
        if status_code == 404:
            return jsonify(
                success=False,
                error_code="GUILD_NOT_FOUND",
                message="The requested guild or service action was not found. Please verify the guild ID."
            ), 404
        return jsonify(
            success=False,
            error_code="GUILD_SERVICE_UNAVAILABLE",
            message="Guild service is temporarily unavailable. Please try again later."
        ), 502
    except requests.RequestException:
        app.logger.exception("Guild service connection failed for action=%s", action)
        return jsonify(
            success=False,
            error_code="GUILD_SERVICE_UNAVAILABLE",
            message="Could not connect to the guild service. Please try again later."
        ), 502


@app.get("/eventinfo")
@app.get("/api/eventinfo")
def event_info():
    """Return clean Free Fire event, notice and update information."""
    region = (request.args.get("region") or "bd").strip().upper()
    if not re.fullmatch(r"[A-Z]{2,3}", region):
        return jsonify(status="error", message="Invalid region. Use a 2-3 letter region code."), 400

    try:
        upstream = requests.get(
            "https://danger-event-info.vercel.app/event",
            params={"region": region.lower(), "key": "DANGERxEVENT"},
            timeout=20,
        )
        upstream.raise_for_status()
        payload = upstream.json()
        if not isinstance(payload, dict):
            raise ValueError("Unexpected API response")
    except (requests.RequestException, ValueError):
        return jsonify(status="error", message="Event information is temporarily unavailable."), 502

    now = int(time.time())

    def clean_items(items, include_link=True):
        cleaned = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            result = {
                "title": str(item.get("title") or "Untitled"),
                "type": str(item.get("type") or "event").lower(),
            }
            for field in ("start", "end"):
                raw = item.get(field)
                try:
                    stamp = int(raw)
                    result[field] = stamp
                    result[field + "_date"] = datetime.fromtimestamp(
                        stamp, timezone.utc
                    ).astimezone(timezone(timedelta(hours=6))).isoformat(timespec="seconds")
                except (TypeError, ValueError, OverflowError, OSError):
                    result[field] = None
                    result[field + "_date"] = None
            start, end = result["start"], result["end"]
            result["status"] = (
                "upcoming" if start is not None and now < start
                else "ended" if end is not None and now > end
                else "live"
            )
            if include_link:
                result["link"] = str(item.get("link") or "").strip() or None
            else:
                result["has_link"] = bool(item.get("has_link") or item.get("link"))
                result["link"] = str(item.get("link") or "").strip() or None
            cleaned.append(result)
        return cleaned

    events = clean_items(payload.get("events"))
    notices = clean_items(payload.get("notices"))
    updates = clean_items(payload.get("updates"), include_link=False)
    return jsonify(
        status="success",
        region=str(payload.get("region") or region),
        timestamp=datetime.now(timezone(timedelta(hours=6))).isoformat(timespec="seconds"),
        total_events=len(events),
        total_notices=len(notices),
        total_updates=len(updates),
        events=events,
        notices=notices,
        updates=updates,
    )


@app.get("/api/player_info")
@api_login_required
def player_info():
    """Return concise, human-readable Free Fire account information."""
    uid = request.args.get("uid", "").strip()
    if not uid or not uid.isdigit():
        return "A valid numeric uid is required.", 400, {"Content-Type": "text/plain; charset=utf-8"}

    try:
        response = requests.get(
            "https://das-ff-info.netlify.app/info",
            params={"uid": uid},
            timeout=20,
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError):
        return "Could not retrieve player information right now.", 502, {"Content-Type": "text/plain; charset=utf-8"}

    basic = payload.get("basicInfo") or {}
    clan = payload.get("clanBasicInfo") or {}
    captain = payload.get("captainBasicInfo") or {}
    pet = payload.get("petInfo") or {}
    social = payload.get("socialInfo") or {}
    diamonds = payload.get("diamondCostRes") or {}
    credit = payload.get("creditScoreInfo") or {}

    def account_date(value):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d")
        except (TypeError, ValueError, OverflowError, OSError):
            return "N/A"

    def number(value):
        try:
            return f"{int(value):,}"
        except (TypeError, ValueError):
            return str(value if value is not None else "N/A")

    lines = [
        "FREE FIRE ACCOUNT INFO",
        "",
        "PLAYER INFORMATION",
        f"Nickname: {basic.get('nickname', 'N/A')}",
        f"Level: {number(basic.get('level'))}",
        f"Region: {basic.get('region', 'N/A')}",
        f"EXP: {number(basic.get('exp'))}",
        f"Likes: {number(basic.get('liked'))}",
        f"Account Created: {account_date(basic.get('createAt'))}",
        "",
        "RANK INFORMATION",
        f"BR Rank: {basic.get('rank', 'N/A')}",
        f"BR Points: {number(basic.get('rankingPoints'))}",
        f"CS Rank: {basic.get('csRank', 'N/A')}",
        f"CS Points: {number(basic.get('csRankingPoints'))}",
        f"Badges: {number(basic.get('badgeCnt'))}",
    ]

    if clan:
        clan_name = str(clan.get("clanName", "N/A")).strip().strip('"')
        lines.extend([
            "",
            "GUILD INFORMATION",
            f"Guild: {clan_name}",
            f"Guild ID: {clan.get('clanId', 'N/A')}",
            f"Guild Level: {clan.get('clanLevel', 'N/A')}",
            f"Members: {clan.get('memberNum', 'N/A')}/{clan.get('capacity', 'N/A')}",
        ])
        if captain:
            lines.append(f"Captain: {captain.get('nickname', 'N/A')}")

    if pet:
        lines.extend([
            "",
            "PET INFORMATION",
            f"Level: {pet.get('level', 'N/A')}",
            f"EXP: {number(pet.get('exp'))}",
        ])

    lines.extend([
        "",
        "ADDITIONAL INFORMATION",
        f"Diamonds Spent: {number(diamonds.get('diamondCost'))}",
        f"Credit Score: {credit.get('creditScore', 'N/A')}",
    ])

    signature = str(social.get("signature", "")).strip()
    if signature:
        lines.extend(["", "DESCRIPTION", signature])

    return "\n".join(lines), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.post("/api/admin")
def admin_login():
    # Password-only admin login: the configured PANEL_USER is used when available.
    data = request.get_json(silent=True) or {}
    password = str(data.get("password") or "")
    if data.get("action") != "login" or not password:
        return jsonify(status="error", message="Enter the admin password."), 400
    with get_db() as conn:
        if PANEL_USER:
            admins = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE role = 'admin' AND username = ?",
                (PANEL_USER,)
            ).fetchall()
        else:
            admins = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE role = 'admin' ORDER BY id"
            ).fetchall()
    admin_user = next((row for row in admins if check_password_hash(row["password_hash"], password)), None)
    if not admin_user:
        return jsonify(status="error", message="Invalid admin password."), 403
    session.clear()
    session["logged_in"] = True
    session["user_id"] = admin_user["id"]
    session["username"] = admin_user["username"]
    session["is_admin"] = True
    return jsonify(status="success")

@app.post("/api/admin/files")
@app.post("/api/admin/action")
@api_login_required
def admin_files():
    data = request.get_json(silent=True) or {}
    if not admin_allowed(data):
        return jsonify(status="error", message="Unauthorized"), 403
    action = data.get("action")
    if action == "list_files":
        action = "list"
    if action == "broadcast":
        message = str(data.get("message", "")).strip()
        if not message:
            return jsonify(status="error", message="Message is empty"), 400
        socketio.emit("broadcast_msg", {"message": message})
        return jsonify(status="success", message="Broadcast sent")
    if action == "list":
        ignored = {".git", "__pycache__", ".venv", "venv", "node_modules", "private_users"}
        found = []
        for root, dirs, files in os.walk(BASE_DIR):
            dirs[:] = [d for d in dirs if d not in ignored and not d.startswith(".")]
            for filename in files:
                if filename == "bot.txt" or filename.startswith(".env"):
                    continue
                path = Path(root) / filename
                found.append(str(path.relative_to(BASE_DIR)))
        return jsonify(status="success", files=sorted(found))
    try:
        filename = data.get("filename")
        if action == "read":
            path = safe_project_file(filename)
            return jsonify(status="success", content=path.read_text(encoding="utf-8"))
        if action == "write":
            candidate = (BASE_DIR / str(filename or "")).resolve()
            if candidate == BASE_DIR or BASE_DIR not in candidate.parents:
                raise ValueError("Invalid file path")
            relative = candidate.relative_to(BASE_DIR)
            if "private_users" in relative.parts or candidate.name == "bot.txt" or candidate.name.startswith(".env"):
                raise ValueError("Credential files cannot be edited from the panel")
            if candidate.suffix not in {".py", ".html", ".css", ".js", ".txt", ".json", ".yml", ".yaml"}:
                raise ValueError("File type is not editable from this panel")
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_text(str(data.get("content", "")), encoding="utf-8")
            return jsonify(status="success", message=f"Saved: {filename}")
        return jsonify(status="error", message="Unknown file action"), 400
    except (OSError, ValueError) as exc:
        return jsonify(status="error", message=str(exc)), 400


@app.post("/api/admin/broadcast")
@api_login_required
def admin_broadcast():
    data = request.get_json(silent=True) or {}
    if not admin_allowed(data):
        return jsonify(status="error", message="Unauthorized"), 403
    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify(status="error", message="Message is empty"), 400
    socketio.emit("broadcast_msg", {"message": message})
    return jsonify(status="success")


@app.post("/api/control")
@api_login_required
def control_bot():
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "")).lower()
    name = str(data.get("name") or "default").strip()
    if not name or len(name) > 64:
        return jsonify(status="error", message="Invalid session name"), 400

    user_id = int(session.get("user_id"))
    session_key = (user_id, name)
    with process_lock:
        current = user_sessions.get(session_key)
        running = bool(current and current["proc"].poll() is None)

        if action == "stop":
            if not running:
                user_sessions.pop(session_key, None)
                return jsonify(status="error", message="Bot is not running", running=False), 404
            proc = current["proc"]
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            user_sessions.pop(session_key, None)
            paused_at = time.time()
            with get_db() as conn:
                conn.execute(
                    "UPDATE bot_run_windows SET paused_at=? WHERE user_id=? AND session_name=? AND expires_at>?",
                    (paused_at, session.get("user_id"), name, paused_at),
                )
                window = conn.execute(
                    "SELECT started_at, expires_at, paused_at FROM bot_run_windows WHERE user_id=? AND session_name=?",
                    (session.get("user_id"), name),
                ).fetchone()
            remaining = max(0, int(float(window["expires_at"]) - float(window["paused_at"] or paused_at))) if window else 0
            return jsonify(status="success", message="BOT STOPPED — TIMER PAUSED", running=False,
                started_at=float(window["started_at"]) if window else None,
                expires_at=float(window["expires_at"]) if window else None,
                rem_sec=remaining)

        if action not in {"start", "restart"}:
            return jsonify(status="error", message="Unsupported action"), 400

        if action == "start" and running:
            return jsonify(status="error", message="Bot is already running", running=True), 409

        uid = str(data.get("uid") or "").strip()
        password = str(data.get("pw") or data.get("password") or "")
        if not uid or not password:
            return jsonify(status="error", message="Save the account name, UID and password before starting or restarting."), 400
        if not uid.isdigit():
            return jsonify(status="error", message="UID must contain digits only"), 400

        # A single payment grants a fixed 2-hour window per user/session.
        now = time.time()
        newly_charged = False
        with get_db() as conn:
            # Serialize billing decisions across requests/workers before reading the run window.
            conn.execute("BEGIN IMMEDIATE")
            window = conn.execute(
                "SELECT started_at, expires_at, paused_at FROM bot_run_windows WHERE user_id=? AND session_name=?",
                (user_id, name),
            ).fetchone()
            window_remaining = 0
            if window:
                reference_time = float(window["paused_at"]) if window["paused_at"] is not None else now
                window_remaining = int(float(window["expires_at"]) - reference_time)
            if window and window_remaining > 0:
                started_at = float(window["started_at"])
                expires_at = now + window_remaining
                conn.execute(
                    "UPDATE bot_run_windows SET expires_at=?, paused_at=NULL WHERE user_id=? AND session_name=?",
                    (expires_at, user_id, name),
                )
            else:
                debit = conn.execute(
                    "UPDATE users SET credits = credits - 4 WHERE id = ? AND credits >= 4",
                    (user_id,),
                )
                if debit.rowcount != 1:
                    row = conn.execute("SELECT credits FROM users WHERE id = ?", (user_id,)).fetchone()
                    balance = int(row["credits"] or 0) if row else 0
                    return jsonify(status="error", message=f"Not enough credits. 4 credits are required for a new 2-hour run window. Balance: {balance}.", credits=balance), 402
                newly_charged = True
                started_at = now
                expires_at = now + 7200
                conn.execute(
                    """INSERT INTO bot_run_windows (user_id, session_name, started_at, expires_at, paused_at)
                       VALUES (?, ?, ?, ?, NULL)
                       ON CONFLICT(user_id, session_name) DO UPDATE SET
                         started_at=excluded.started_at, expires_at=excluded.expires_at, paused_at=NULL""",
                    (user_id, name, started_at, expires_at),
                )

        if action == "restart" and running:
            old_proc = current["proc"]
            old_proc.terminate()
            try:
                old_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                old_proc.kill()
                old_proc.wait(timeout=3)
            user_sessions.pop(session_key, None)

        try:
            config_path = private_bot_config(user_id, name, uid, password)
        except OSError as exc:
            if newly_charged:
                with get_db() as conn:
                    conn.execute("UPDATE users SET credits = credits + 4 WHERE id = ?", (user_id,))
                    conn.execute("DELETE FROM bot_run_windows WHERE user_id=? AND session_name=?", (user_id, name))
            return jsonify(status="error", message=f"Could not save private bot config: {exc}"), 500

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env.pop("BOT_UID", None)
        env.pop("BOT_PASSWORD", None)
        env["BOT_CONFIG_PATH"] = str(config_path)
        env["BOT_HEALTH_PORT"] = "0"

        try:
            proc = subprocess.Popen(
                [sys.executable, "-u", str(BASE_DIR / "main.py")],
                cwd=str(BASE_DIR),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=env,
            )
        except OSError as exc:
            if newly_charged:
                with get_db() as conn:
                    conn.execute("UPDATE users SET credits = credits + 4 WHERE id = ?", (user_id,))
                    conn.execute("DELETE FROM bot_run_windows WHERE user_id=? AND session_name=?", (user_id, name))
            return jsonify(status="error", message=f"Could not start main.py: {exc}. Credit refunded." if newly_charged else f"Could not start main.py: {exc}. Your existing 2-hour window remains active."), 500

        # Do not report a successful Start (or keep a charge) if main.py exits immediately.
        try:
            proc.wait(timeout=2.0)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            exit_code = None

        if exit_code is not None:
            failed_at = time.time()
            with get_db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if newly_charged:
                    conn.execute("UPDATE users SET credits = credits + 4 WHERE id = ?", (user_id,))
                    conn.execute("DELETE FROM bot_run_windows WHERE user_id=? AND session_name=?", (user_id, name))
                else:
                    # Preserve the existing paid time, but pause it because no process stayed alive.
                    conn.execute(
                        "UPDATE bot_run_windows SET paused_at=? WHERE user_id=? AND session_name=?",
                        (failed_at, user_id, name),
                    )
            return jsonify(
                status="error",
                message=(f"Bot exited during startup (code {exit_code}). 4 credits refunded."
                         if newly_charged else f"Bot exited during startup (code {exit_code}). Existing credits were not charged; timer paused."),
                running=False,
                credits_refunded=(4 if newly_charged else 0),
            ), 500

        user_sessions[session_key] = {"proc": proc, "started_at": started_at, "expires_at": expires_at, "user_id": user_id, "name": name}
        threading.Thread(target=stream_logs, args=(proc, name, user_id), daemon=True).start()

        def stop_after_two_hours(process, session_name, deadline):
            while process.poll() is None:
                remaining = deadline - time.time()
                if remaining <= 0:
                    try:
                        process.terminate()
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                    with process_lock:
                        active_key = (int(user_id), session_name)
                        active = user_sessions.get(active_key)
                        if active and active.get("proc") is process:
                            user_sessions.pop(active_key, None)
                    emit_log(session_name, "⏱️ Two-hour run limit reached. Console stopped automatically.", user_id)
                    break
                time.sleep(min(remaining, 5))

        threading.Thread(target=stop_after_two_hours, args=(proc, name, expires_at), daemon=True).start()
        message = "BOT RESTARTED" if action == "restart" else "BOT STARTED"
        return jsonify(status="success", message=message, running=True, rem_sec=max(0, int(expires_at - time.time())), expires_at=expires_at, started_at=started_at, credits_spent=(4 if newly_charged else 0), credits_charged=(4 if newly_charged else 0))

    
@app.get("/api/user/logs")
@api_login_required
def current_user_logs():
    """Return persisted console output for the signed-in user's selected bot session."""
    name = str(request.args.get("name") or "default").strip()[:80]
    try:
        limit = min(max(int(request.args.get("limit", "300")), 1), 500)
    except (TypeError, ValueError):
        limit = 300
    with get_db() as conn:
        rows = conn.execute(
            """SELECT id, session_name, message, created_at
               FROM tcp_bot_user_logs
               WHERE user_id=? AND session_name=?
               ORDER BY id DESC LIMIT ?""",
            (session.get("user_id"), name, limit),
        ).fetchall()
    return jsonify(status="success", logs=[dict(row) for row in reversed(rows)])


@app.get("/api/admin/user-logs")
@api_login_required
def admin_user_logs():
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    try:
        target_id = int(request.args.get("user_id", ""))
        limit = min(max(int(request.args.get("limit", "250")), 1), 500)
    except (TypeError, ValueError):
        return jsonify(status="error", message="Select a valid user."), 400
    with get_db() as conn:
        user = conn.execute("SELECT id, username FROM users WHERE id=?", (target_id,)).fetchone()
        if not user:
            return jsonify(status="error", message="User not found."), 404
        rows = conn.execute(
            """SELECT id, session_name, message, created_at
               FROM tcp_bot_user_logs WHERE user_id=?
               ORDER BY id DESC LIMIT ?""",
            (target_id, limit),
        ).fetchall()
    return jsonify(status="success", user=dict(user), logs=[dict(row) for row in reversed(rows)])


@app.get("/api/control/status")
@api_login_required
def control_status():
    name = str(request.args.get("name") or "default").strip()
    user_id = session.get("user_id")
    now = time.time()
    current = user_sessions.get((int(user_id), name))
    running = bool(current and current["proc"].poll() is None)

    # The paid window belongs to the user/session, not to a single process.
    # Keep reporting its deadline while the bot is stopped so the UI can show
    # the same remaining time after Stop, Start, or Restart.
    with get_db() as conn:
        window = conn.execute(
            "SELECT started_at, expires_at, paused_at FROM bot_run_windows WHERE user_id=? AND session_name=?",
            (user_id, name),
        ).fetchone()

    if window:
        started_at = float(window["started_at"])
        expires_at = float(window["expires_at"])
        reference_time = float(window["paused_at"]) if window["paused_at"] is not None else now
        rem_sec = max(0, int(expires_at - reference_time))
    elif running:
        started_at = float(current.get("started_at", now))
        expires_at = float(current.get("expires_at", now))
        rem_sec = max(0, int(expires_at - now))
    else:
        started_at = None
        expires_at = None
        rem_sec = 0

    return jsonify(status="success", running=running,
        started_at=started_at, expires_at=expires_at, rem_sec=rem_sec)


@socketio.on("connect")
def socket_authenticate():
    if not session.get("logged_in"):
        return False
    user_id = session.get("user_id")
    if user_id is not None:
        join_room("user_" + str(int(user_id)))
    if session.get("is_admin"):
        join_room("admins")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "25491"))
    socketio.run(app, host="0.0.0.0", port=port, allow_unsafe_werkzeug=True)
