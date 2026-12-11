import os
import sys
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from functools import wraps
from urllib.parse import urlencode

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

user_sessions = {}
process_lock = threading.RLock()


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


@app.post("/api/login_auth")
def login_auth():
    data = request.get_json(silent=True) or {}
    if not PANEL_PASS:
        return jsonify(status="error", message="Set PANEL_PASS in hosting environment variables."), 503
    if data.get("username") == PANEL_USER and data.get("password") == PANEL_PASS:
        session.clear()
        session["logged_in"] = True
        return jsonify(status="success")
    return jsonify(status="error"), 401


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(status="success")


@app.get("/")
@login_required
def index():
    return render_template("index.html")


@app.get("/admin")
@login_required
def admin_page():
    return render_template("admin.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok")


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
@api_login_required
def admin_login():
    data = request.get_json(silent=True) or {}
    if data.get("action") != "login" or not (
        ADMIN_PASSKEY and str(data.get("password", "")) == ADMIN_PASSKEY
    ):
        return jsonify(status="error", message="Invalid admin passkey"), 403
    session["is_admin"] = True
    return jsonify(status="success", users=[
        {"name": name, "rem_min": "—"} for name in user_sessions
    ])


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
            return jsonify(status="error", message="UID and password are required"), 400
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
