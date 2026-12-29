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
    for secret in (VPLINK_API_KEY,):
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
            CREATE TABLE IF NOT EXISTS user_time_limits (
                user_id INTEGER PRIMARY KEY,
                limit_seconds INTEGER NOT NULL DEFAULT 7200,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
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
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'user', ?)",
                (username, generate_password_hash(password), created_at)
            )
            conn.execute("INSERT OR IGNORE INTO user_time_limits (user_id, limit_seconds, updated_at) VALUES (?, 7200, ?)",
                         (cursor.lastrowid, created_at))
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
    return jsonify(status="success", message="Account created successfully."), 201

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
        row = conn.execute("SELECT username FROM users WHERE id = ?", (session.get("user_id"),)).fetchone()
    if not row:
        session.clear()
        return jsonify(status="error", message="User not found"), 404
    return jsonify(status="success", username=row["username"])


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

@app.get("/admin")
def admin_route():
    if not session.get("logged_in") or not session.get("is_admin"):
        return render_template("admin_login.html")
    return render_template("admin.html")


@app.get("/api/admin/users")
@api_login_required
def admin_users():
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    with get_db() as conn:
        rows = conn.execute("""
            SELECT u.id, u.username, u.role, u.created_at,
                   COALESCE(t.limit_seconds, 7200) AS limit_seconds
            FROM users u LEFT JOIN user_time_limits t ON t.user_id=u.id
            ORDER BY u.id DESC
        """).fetchall()
    return jsonify(status="success", users=[dict(row) for row in rows])


@app.post("/api/admin/time-limit")
@api_login_required
def admin_update_time_limit():
    if not session.get("is_admin"):
        return jsonify(status="error", message="Admin access required."), 403
    data = request.get_json(silent=True) or {}
    try:
        target_id, hours = int(data.get("user_id")), float(data.get("hours"))
    except (TypeError, ValueError):
        return jsonify(status="error", message="Enter a valid user ID and hours."), 400
    if not 1 <= hours <= 8760:
        return jsonify(status="error", message="Hours must be between 1 and 8760."), 400
    mode = str(data.get("mode") or "add").lower()
    if mode not in {"add", "set"}:
        return jsonify(status="error", message="Invalid action."), 400
    seconds, now = int(hours * 3600), datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        target = conn.execute("SELECT id, username, role FROM users WHERE id=?", (target_id,)).fetchone()
        if not target or target["role"] == "admin":
            return jsonify(status="error", message="User not found or is an admin."), 404
        conn.execute("INSERT OR IGNORE INTO user_time_limits (user_id, limit_seconds, updated_at) VALUES (?, 7200, ?)", (target_id, now))
        if mode == "add":
            conn.execute("UPDATE user_time_limits SET limit_seconds=limit_seconds+?, updated_at=? WHERE user_id=?", (seconds, now, target_id))
            conn.execute("UPDATE bot_run_windows SET expires_at=expires_at+? WHERE user_id=?", (seconds, target_id))
        else:
            conn.execute("UPDATE user_time_limits SET limit_seconds=?, updated_at=? WHERE user_id=?", (seconds, now, target_id))
        updated = conn.execute("SELECT limit_seconds FROM user_time_limits WHERE user_id=?", (target_id,)).fetchone()
    if mode == "add":
        for key, active in list(user_sessions.items()):
            if key[0] == target_id:
                active["expires_at"] = float(active.get("expires_at", time.time())) + seconds
    return jsonify(status="success", username=target["username"], limit_seconds=int(updated["limit_seconds"]))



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

        # Runtime allowance is configured independently for each user by the admin.
        now = time.time()
        with get_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT OR IGNORE INTO user_time_limits (user_id, limit_seconds, updated_at) VALUES (?, 7200, ?)",
                         (user_id, datetime.now(timezone.utc).isoformat()))
            limit_row = conn.execute("SELECT limit_seconds FROM user_time_limits WHERE user_id=?", (user_id,)).fetchone()
            user_limit_seconds = max(60, int(limit_row["limit_seconds"] or 7200))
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
                started_at = now
                expires_at = now + user_limit_seconds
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
            return jsonify(status="error", message=f"Could not start main.py: {exc}"), 500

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
                conn.execute("UPDATE bot_run_windows SET paused_at=? WHERE user_id=? AND session_name=?",
                             (failed_at, user_id, name))
            return jsonify(
                status="error",
                message=f"Bot exited during startup (code {exit_code}). Runtime timer paused.",
                running=False,
            ), 500

        user_sessions[session_key] = {"proc": proc, "started_at": started_at, "expires_at": expires_at, "user_id": user_id, "name": name}
        threading.Thread(target=stream_logs, args=(proc, name, user_id), daemon=True).start()

        def stop_after_limit(process, session_name, deadline):
            while process.poll() is None:
                with get_db() as conn:
                    active_window = conn.execute("SELECT expires_at, paused_at FROM bot_run_windows WHERE user_id=? AND session_name=?",
                                                 (user_id, session_name)).fetchone()
                if not active_window or active_window["paused_at"] is not None:
                    break
                deadline = float(active_window["expires_at"])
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

        threading.Thread(target=stop_after_limit, args=(proc, name, expires_at), daemon=True).start()
        message = "BOT RESTARTED" if action == "restart" else "BOT STARTED"
        return jsonify(status="success", message=message, running=True, rem_sec=max(0, int(expires_at - time.time())), expires_at=expires_at, started_at=started_at)

    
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
