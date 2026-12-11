import os
import sys
import re
import sqlite3
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from functools import wraps
from urllib.parse import urlencode, urljoin
from html.parser import HTMLParser

from werkzeug.security import generate_password_hash, check_password_hash

import requests
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_socketio import SocketIO

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__, template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32).hex(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
socketio = SocketIO(app, cors_allowed_origins=[], async_mode="threading")

PANEL_USER = os.environ.get("PANEL_USER", "admin")
PANEL_PASS = os.environ.get("PANEL_PASS", "")
ADMIN_PASSKEY = os.environ.get("ADMIN_PASSKEY", "")
GUILD_API_BASE = os.environ.get(
    "GUILD_API_BASE", "https://danger-guild-management.vercel.app"
).rstrip("/")
CREDIT_SITE_URL = os.environ.get("CREDIT_SITE_URL", "https://diablo-tcp-creadit.vercel.app").rstrip("/")
CREDIT_SHARED_SECRET = os.environ.get("TCP_CREDIT_SHARED_SECRET", "")
VPLINK_API_KEY = os.environ.get("VPLINK_API_KEY", "").strip()
VPLINK_QUICKLINK_ENDPOINT = "https://vplink.in/st"

class _QuickLinkFormParser(HTMLParser):
    """Read VPLINK's hidden QuickLink form and its hidden fields."""
    def __init__(self):
        super().__init__()
        self.action = ""
        self.method = "get"
        self.fields = {}
        self._in_form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "form" and (attrs.get("id") == "quick-link" or not self._in_form):
            self._in_form = True
            self.action = attrs.get("action", "")
            self.method = (attrs.get("method") or "get").lower()
        elif tag.lower() == "input" and self._in_form:
            name = attrs.get("name")
            if name:
                self.fields[name] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self._in_form:
            self._in_form = False


def _vplink_short_url(destination_url):
    """Follow VPLINK's documented hidden-form POST handshake; do not follow the final short-link redirect."""
    with requests.Session() as client:
        first = client.get(
            VPLINK_QUICKLINK_ENDPOINT,
            params={"api": VPLINK_API_KEY, "url": destination_url},
            timeout=20,
            allow_redirects=False,
        )
        if first.is_redirect:
            location = first.headers.get("Location", "")
            return urljoin(first.url, location) if location else ""
        if not first.ok:
            raise RuntimeError(f"VPLINK initial request returned HTTP {first.status_code}")

        parser = _QuickLinkFormParser()
        parser.feed(first.text or "")
        if not parser.action:
            # Some API responses return a URL directly instead of a form.
            try:
                data = first.json()
                if isinstance(data, dict):
                    direct = data.get("shortenedUrl") or data.get("short_url") or data.get("shortUrl") or data.get("url")
                    if isinstance(direct, str) and direct.startswith(("https://", "http://")):
                        return direct
            except ValueError:
                pass
            match = re.search(r'https?://[^\s\"\'<>]+', first.text or "")
            return match.group(0).rstrip("),.;") if match else ""

        form_url = urljoin(first.url, parser.action)
        method = parser.method.upper()
        if method == "POST":
            result = client.post(form_url, data=parser.fields, timeout=20, allow_redirects=False)
        else:
            result = client.get(form_url, params=parser.fields, timeout=20, allow_redirects=False)

        if result.is_redirect:
            location = result.headers.get("Location", "")
            return urljoin(result.url, location) if location else ""
        if not result.ok:
            raise RuntimeError(f"VPLINK form submission returned HTTP {result.status_code}")

        # Keep the exact post-submit response shape in Railway logs so the
        # next parser change is based on VPLINK's real response, not guesses.
        app.logger.warning(
            "VPLINK form response diagnostic: status=%s content_type=%s location=%s body=%s",
            result.status_code,
            result.headers.get("Content-Type", ""),
            _safe_upstream_preview(result.headers.get("Location", "")),
            _safe_upstream_preview(result.text),
        )

        try:
            data = result.json()
            if isinstance(data, dict):
                direct = data.get("shortenedUrl") or data.get("short_url") or data.get("shortUrl") or data.get("url")
                if isinstance(direct, str) and direct.startswith(("https://", "http://")):
                    return direct
        except ValueError:
            pass
        match = re.search(r'https?://[^\s\"\'<>]+', result.text or "")
        return match.group(0).rstrip("),.;") if match else ""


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
    if candidate.name == "bot.txt" or candidate.name.startswith(".env"):
        raise ValueError("Credential files are not accessible from the panel")
    if not candidate.is_file():
        raise FileNotFoundError("File not found")
    return candidate


def emit_log(name, line):
    socketio.emit("new_log", {"data": line.rstrip(), "msg": line.rstrip(), "user": name})


def stream_logs(proc, name):
    try:
        for line in iter(proc.stdout.readline, ""):
            if line:
                emit_log(name, line)
    finally:
        if proc.stdout:
            proc.stdout.close()
        with process_lock:
            current = user_sessions.get(name)
            if current and current.get("proc") is proc:
                user_sessions.pop(name, None)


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
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'user', ?)",
                (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat())
            )
    except sqlite3.IntegrityError:
        return jsonify(status="error", message="That username is already taken."), 409
    return jsonify(status="success", message="Account created. You can now sign in."), 201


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
        return redirect(url_for("admin_page"))
    return render_template("admin_login.html")


@app.get("/admin")
@app.get("/admin-panel")
@login_required
def admin_page():
    if not session.get("is_admin"):
        return redirect(url_for("admin_login_page"))
    return render_template("admin.html")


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


def _create_credit_for_user(tcp_user_id):
    """Create a unique claim and attempt VPLINK generation; return a safe result."""
    created_at = datetime.now(timezone.utc).isoformat()
    claim_id = None
    claim_url = None
    short_url = None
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
        short_url = _vplink_short_url(claim_url)
        if not short_url or not short_url.startswith(("https://", "http://")):
            raise RuntimeError("VPLINK did not return a usable short URL.")
        status = "SUCCESS"
        error = None
    except Exception as exc:
        status = "FAILED"
        error = _safe_upstream_preview(exc)[:300]
        app.logger.warning("Credit link generation failed for user_id=%s: %s", tcp_user_id, error)
    with get_db() as conn:
        conn.execute(
            """INSERT INTO credit_link_logs
               (tcp_user_id, claim_id, claim_url, vplink_url, status, error, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (int(tcp_user_id), claim_id, claim_url, short_url, status, error, created_at),
        )
    return {"status": status.lower(), "claimId": claim_id, "claimUrl": claim_url,
            "url": short_url, "error": error}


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
        return jsonify(
            status="success",
            vplink={"configured": bool(VPLINK_API_KEY), "endpoint": VPLINK_QUICKLINK_ENDPOINT},
            credit_service={"configured": bool(CREDIT_SHARED_SECRET), "site": CREDIT_SITE_URL},
            users=[dict(row) for row in users],
            links=[dict(row) for row in links],
            audits=[dict(row) for row in audits],
        )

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

    if action == "generate":
        if not CREDIT_SHARED_SECRET or not VPLINK_API_KEY:
            return jsonify(status="error", message="Credit service secret or VPLINK API key is not configured."), 503
        try:
            target_id = int(data.get("user_id"))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Select a valid user."), 400
        with get_db() as conn:
            target = conn.execute("SELECT id, username FROM users WHERE id=?", (target_id,)).fetchone()
        if not target:
            return jsonify(status="error", message="User not found."), 404
        result = _create_credit_for_user(target_id)
        if result["status"] != "success":
            return jsonify(status="error", message=result["error"] or "Link generation failed.",
                           claimId=result["claimId"]), 502
        return jsonify(status="success", username=target["username"],
                       claimId=result["claimId"], claimUrl=result["claimUrl"], url=result["url"])

    return jsonify(status="error", message="Unknown credit action."), 400


@app.post("/api/credit-link")
@api_login_required
def create_credit_link():
    if not CREDIT_SHARED_SECRET:
        return jsonify(status="error", message="Credit link is not configured on the server."), 503
    if not VPLINK_API_KEY:
        return jsonify(status="error", message="VPLINK_API_KEY is missing from the server environment."), 503
    result = _create_credit_for_user(int(session["user_id"]))
    if result["status"] != "success":
        return jsonify(status="error", message=result["error"] or "VPLINK link generation failed.",
                       claimId=result["claimId"]), 502
    return jsonify(status="success", url=result["url"], claimId=result["claimId"])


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
    except requests.RequestException as exc:
        return jsonify(success=False, error=f"Guild API request failed: {exc}"), 502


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
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if data.get("action") != "login" or not username or not password:
        return jsonify(status="error", message="Enter admin username and password."), 400
    with get_db() as conn:
        admin_user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
    if not admin_user or admin_user["role"] != "admin" or not check_password_hash(admin_user["password_hash"], password):
        return jsonify(status="error", message="Invalid admin username or password."), 403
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
        ignored = {".git", "__pycache__", ".venv", "venv", "node_modules"}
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
            if candidate.name == "bot.txt" or candidate.name.startswith(".env"):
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

    with process_lock:
        current = user_sessions.get(name)
        running = bool(current and current["proc"].poll() is None)

        if action == "stop":
            if not running:
                user_sessions.pop(name, None)
                return jsonify(status="error", message="Bot is not running", running=False), 404
            proc = current["proc"]
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            user_sessions.pop(name, None)
            return jsonify(status="success", message="BOT STOPPED", running=False)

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

        if action == "restart" and running:
            old_proc = current["proc"]
            old_proc.terminate()
            try:
                old_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                old_proc.kill()
                old_proc.wait(timeout=3)
            user_sessions.pop(name, None)

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["BOT_UID"] = uid
        env["BOT_PASSWORD"] = password
        # app.py owns Railway's PORT; prevent a child-process port collision.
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

        user_sessions[name] = {"proc": proc}
        threading.Thread(target=stream_logs, args=(proc, name), daemon=True).start()
        message = "BOT RESTARTED" if action == "restart" else "BOT STARTED"
        return jsonify(status="success", message=message, running=True)


@socketio.on("connect")
def socket_authenticate():
    if not session.get("logged_in"):
        return False


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "25491"))
    socketio.run(app, host="0.0.0.0", port=port, allow_unsafe_werkzeug=True)
