
import asyncio
import time
import sys
import os
from cfonts import render

import DIABLO_AetherLogin
import DIABLO_NovaCore

from DIABLO_NovaCore import (
    TcPOnLine, TcPChaT,
    build_ob55_online_auth, create_auth_token_chat,
    bot_uid, ToKen, region
)
import random
from pathlib import Path


def load_bot_credentials():
    """Read bot_uid and bot_password from bot.txt beside main.py."""
    env_uid = os.environ.get("BOT_UID", "").strip()
    env_password = os.environ.get("BOT_PASSWORD", "")
    if env_uid or env_password:
        if not env_uid or not env_password:
            raise ValueError("Both BOT_UID and BOT_PASSWORD environment variables are required.")
        if not env_uid.isdigit():
            raise ValueError("BOT_UID must contain digits only.")
        return env_uid, env_password

    configured_path = os.environ.get("BOT_CONFIG_PATH", "").strip()
    config_path = Path(configured_path).resolve() if configured_path else Path(__file__).resolve().with_name("bot.txt")
    if not config_path.is_file():
        raise FileNotFoundError(
            f"{config_path.name} not found. Create it with bot_uid=... and bot_password=..."
        )

    values = {}
    for line_number, raw_line in enumerate(
        config_path.read_text(encoding="utf-8-sig").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(
                f"Invalid {config_path.name} line {line_number}: use key=value format."
            )
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        # Accept the canonical keys and the legacy keys used by older panels.
        aliases = {"uid": "bot_uid", "password": "bot_password"}
        key = aliases.get(key, key)
        if key in ("bot_uid", "bot_password"):
            values[key] = value

    missing = [key for key in ("bot_uid", "bot_password") if not values.get(key)]
    if missing:
        raise ValueError(
            f"Missing value(s) in {config_path.name}: {', '.join(missing)}"
        )
    if not values["bot_uid"].isdigit():
        raise ValueError("bot_uid in bot.txt must contain digits only.")

    return values["bot_uid"], values["bot_password"]

def get_random_color():
    colors = [
        "20E3D2",
        "9B5DE5",
        "F15BB5",
        "FEE440",
        "00BBF9",
        "00F5D4",
        "C77DFF",
        "FF7B72"
    ]
    return random.choice(colors)


async def MaiiiinE():
    global bot_uid, ToKen, region

    try:
        Uid, Pw = load_bot_credentials()
    except (FileNotFoundError, ValueError) as e:
        log("ERROR", f"bot.txt configuration error: {e}")
        return

    REGION_PREF = "BD"

    print_banner()
    log("INFO", "Starting login process ...")
    log("INFO", f"Target region: {REGION_PREF}")

    try:
        result = await DIABLO_AetherLogin.do_login(Uid, Pw, REGION_PREF)
    except Exception as e:
        log("ERROR", f"Login error: {e}")
        return

    if not result:
        log("ERROR", "Login failed।")
        await asyncio.sleep(10)
        return

    DIABLO_NovaCore.bot_uid = result["bot_uid"]
    DIABLO_NovaCore.ToKen = result["token"]
    DIABLO_NovaCore.region = result["region"]

    key = result["key"]
    iv = result["iv"]
    timestamp = result["timestamp"]
    online_ip = result["online_ip"]
    online_port = result["online_port"]
    chat_ip = result["chat_ip"]
    chat_port = result["chat_port"]
    acc_name = result["account_name"]
    clan_id = result.get("clan_id")
    clan_data = result.get("clan_data")

    # FINAL PREMIUM STATUS DISPLAY
    os.system("clear")

    RESET = "\033[0m"
    CYAN = "\033[1;36m"
    GREEN = "\033[1;32m"
    PURPLE = "\033[1;35m"

    print(PURPLE + "╔" + "═" * 58 + "╗" + RESET)
    print("\033[1;31m" + r"""
██████╗ ██╗ █████╗ ██████╗ ██╗      ██████╗
██╔══██╗██║██╔══██╗██╔══██╗██║     ██╔═══██╗
██║  ██║██║███████║██████╔╝██║     ██║   ██║
██║  ██║██║██╔══██║██╔══██╗██║     ██║   ██║
██████╔╝██║██║  ██║██████╔╝███████╗╚██████╔╝
╚═════╝ ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝ ╚═════╝
""" + RESET)
    print(PURPLE + "╚" + "═" * 58 + "╝" + RESET)

    print_box("ACCOUNT INFORMATION", [
        f"UID          : {result['bot_uid']}",
        f"NAME         : {acc_name}",
        f"REGION       : {result['region']}",
        f"CLAN ID      : {clan_id or 'None'}",
        f"CHAT SERVER  : {chat_ip}:{chat_port}",
        f"GAME SERVER  : {online_ip}:{online_port}",
    ], GREEN)

    print_box("BOT STATUS", [
        "Login successful",
        "Authorization ready",
        "Preparing TCP connection",
    ], PURPLE)

    log("INFO", "Generating authentication token ...")

    ChatAutH = create_auth_token_chat(
        int(result["bot_uid"]), result["token"],
        int(timestamp), key, iv
    )
    OnlineAutH, _ = build_ob55_online_auth(
        int(result["bot_uid"]), result["token"],
        int(timestamp), key, iv
    )

    log("OK", "Authentication token generated।")

    log("WAIT", "Connecting to chat server ...")
    ready_event = asyncio.Event()

    t1 = asyncio.create_task(
        TcPChaT(
            chat_ip, chat_port, ChatAutH, key, iv,
            ready_event, result["region"],
            clan_id=clan_id,
            clan_data=clan_data,
        )
    )

    try:
        await asyncio.wait_for(ready_event.wait(), timeout=45)
    except asyncio.TimeoutError:
        t1.cancel()
        await asyncio.gather(t1, return_exceptions=True)
        raise RuntimeError("Chat server did not become ready within 45 seconds.")
    log("OK", "Chat server connected successfully।")

    await asyncio.sleep(1)

    log("WAIT", "Connecting to online server ...")

    t2 = asyncio.create_task(
        TcPOnLine(online_ip, online_port, key, iv, OnlineAutH)
    )

    print()
    print("═" * 70)
    print(render('BOT ONLINE', colors=['green', 'white'], align='center'))
    print("═" * 70)
    print_line("OWNER", "DIABLO")
    print_line("REGION", result['region'])
    print_line("BOT UID", result['bot_uid'])
    print_line("NAME", acc_name)
    print_line("CLAN", str(clan_id) if clan_id else "None")
    print_line("STATUS", "\033[1;32m● RUNNING\033[0m")
    print("═" * 70)

    await asyncio.gather(t1, t2)
    
    
def log(level, message):
    icons = {
        "INFO":  ("\033[1;36m", "ℹ"),
        "OK":    ("\033[1;32m", "✔"),
        "WAIT":  ("\033[1;33m", "⏳"),
        "WARN":  ("\033[1;33m", "⚠"),
        "ERROR": ("\033[1;31m", "✘"),
        "BOT":   ("\033[1;35m", "★"),
    }

    color, icon = icons.get(
        level,
        ("\033[1;37m", "•")
    )

    reset = "\033[0m"
    timestamp = time.strftime("%H:%M:%S")

    print(
        f"\033[1;90m[{timestamp}]{reset} "
        f"{color}{icon} {level:<5}{reset} │ {message}"
    )
#________________________________________________________DIABLO-DIABLO UI________________#


def log(level, message):
    icons = {
        "INFO": ("\033[1;36m", "ℹ"),
        "OK": ("\033[1;32m", "✔"),
        "WAIT": ("\033[1;33m", "⏳"),
        "WARN": ("\033[1;33m", "⚠"),
        "ERROR": ("\033[1;31m", "✘"),
        "BOT": ("\033[1;35m", "★"),
    }

    color, icon = icons.get(level, ("\033[1;37m", "•"))
    reset = "\033[0m"
    ts = time.strftime("%H:%M:%S")

    print(f"\033[1;90m[{ts}]{reset} {color}{icon} {level:<5}{reset} │ {message}")



def print_banner():
    color = get_random_color()

    print(f"\033[1;35m{'═' * 60}\033[0m")
    print(render("DIABLO", colors=["red", "cyan"], align="center"))
    print(render("PREMIUM TCP BOT", colors=["red", "yellow"], align="center"))
    print(f"\033[1;31m{'═' * 60}\033[0m")
    print(render("★ EVO • TEAM • MATCH ★", colors=["red", "white"], align="center"))
    print(render("© DIABLO PREMIUM", colors=["cyan", "white"], align="center"))
    print(f"\033[1;35m{'═' * 60}\033[0m")

def print_box(title, lines, color="\033[1;35m"):
    width = 60
    reset = "\033[0m"

    print(f"\n{color}┌{'─' * width}┐{reset}")
    print(f"{color}│{reset} {title.center(width - 1)}{color}│{reset}")
    print(f"{color}├{'─' * width}┤{reset}")

    for line in lines:
        print(f"{color}│{reset} {line:<{width - 1}}{color}│{reset}")

    print(f"{color}└{'─' * width}┘{reset}")


def print_line(title, value, icon="➤"):
    print(
        f"  {icon} \033[1;36m{title:<14}\033[0m : "
        f"\033[1;33m{value}\033[0m"
    )



async def _handle_health_request(reader, writer):
    try:
        await reader.read(1024)
        body = b"DIABLO bot is running"
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + body
        )
        writer.write(response)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def start_health_server():
    # A dashboard-spawned child sets BOT_HEALTH_PORT=0 because app.py
    # already owns Railway's PORT. A standalone bot binds Railway's PORT.
    configured_port = os.getenv("BOT_HEALTH_PORT")
    if configured_port == "0":
        return None

    port = int(configured_port or os.getenv("PORT", "25491"))
    server = await asyncio.start_server(
        _handle_health_request, "0.0.0.0", port
    )
    log("OK", f"Bot health endpoint listening on 0.0.0.0:{port}")
    return server


async def _run_bot_forever():
    attempt = 0
    while True:
        attempt += 1
        try:
            log("BOT", f"Session #{attempt} starting ...")
            await asyncio.wait_for(MaiiiinE(), timeout=7 * 60 * 60)
            # MaiiiinE can return after a failed login or a disconnected TCP session.
            await asyncio.sleep(10)
        except asyncio.TimeoutError:
            log("WARN", "Session time limit reached. Restarting ...")
            await asyncio.sleep(3)
        except KeyboardInterrupt:
            log("WARN", "Bot has been stopped।")
            raise
        except Exception as e:
            log("ERROR", f"Session error: {e}")
            await asyncio.sleep(10)


async def StarTinG():
    health_server = await start_health_server()
    if health_server is None:
        await _run_bot_forever()
    else:
        async with health_server:
            await _run_bot_forever()


if __name__ == '__main__':
    try:
        asyncio.run(StarTinG())
    except KeyboardInterrupt:
        print("\nBot has been stopped।")
