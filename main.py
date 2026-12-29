
import asyncio
import time
import sys
import os
from cfonts import render

import DIABLO_AetherLogin
import DIABLO_NovaCore
import importlib

# Reload the current repository module before importing command handlers.
importlib.reload(DIABLO_NovaCore)
print("[DIABLO] Social command design: NOVA_SOCIAL_V2")

from DIABLO_NovaCore import (
    TcPOnLine, TcPChaT,
    build_ob55_online_auth, create_auth_token_chat,
    bot_uid, ToKen, region
)
import random
from pathlib import Path


# DIABLO VOICE + MUSIC ENGINE (embedded directly in main.py)
import asyncio,json,os,random,struct,time
from pathlib import Path
APP="FFD58FB4F76F648C2A5E21EBCFA3AAE81B4C9B7D97"; UUID="549d9699-0c7f-4b19-89c5-4f5b56ea9708"
DISPATCH=[("148.222.67.12",6674),("148.222.82.60",6674)]; TOKEN=0x6050BE7E
ROOM=None; SQUAD=None; VOICE=None; VTASK=None; SEARCH={}; QUEUE=[]; PLAYLIST=[]; CURRENT=None; VOL=1.0; PTASK=None
CACHE=Path("music_cache");CACHE.mkdir(exist_ok=True)
def vi(n):
 b=bytearray()
 while 1:
  x=n&127;n>>=7;b.append(x|(128 if n else 0))
  if not n:return bytes(b)
def vs(f,v):
 b=v.encode() if isinstance(v,str) else v
 return vi(f*8+2)+vi(len(b))+b
def vn(f,v):return vi(f*8)+vi(int(v))
def fr(b):return struct.pack(">I",len(b))+b
def dev(r):return APP+str(r or "BD").upper()
def inn(t,r):return vn(1,t)+vn(2,11)+vn(3,1)+vs(4,"samsung")+vs(5,"14")+vn(6,562135118)+vs(7,"armeabi-v7a")+vs(8,"")+vs(9,UUID)+vs(10,dev(r)[:42])+vs(11,"voice")+vs(12,"SM-E135F")+vn(13,1)+vs(14,"exynos850")
def server(room,r):return fr(vs(1,f"{dev(r)}_{room}")+vs(2,inn(17,r))+vn(3,2)+vs(4,"ie"))
def auth(room,uid,r):return fr(vs(1,inn(7,r))+vs(2,f"{dev(r)}_{room}")+vn(4,5)+vn(5,1)+vn(6,1104)+vn(7,0)+vn(8,0)+vn(10,1)+vs(11,str(uid))+vn(12,0)+vn(14,0)+vn(16,1))
def ping(s,r):return fr(vs(1,inn(9,r))+vn(2,s))
def type30(s,room,r):return fr(vs(1,inn(30,r))+vn(2,s)+vs(3,f"{dev(r)}_{room}")+vn(4,1073121296))
def joins(s,u,room,r):
 a=fr(vs(1,inn(24,r))+vn(2,s)+vs(3,str(u))+vn(4,0)+vn(5,0));b=fr(vs(1,inn(24,r))+vn(2,s)+vs(3,str(u))+vn(4,1)+vn(5,0));c=fr(vs(1,inn(35,r))+vn(2,s)+vs(3,f"{dev(r)}_{room}")+vn(4,0)+vn(5,2**64-1)+vn(6,1));return a+b+c
def allp(s,room,r):return fr(vs(1,inn(55,r))+vn(2,s)+vs(3,f"{dev(r)}_{room}")+vs(4,"all"))
def binp(s,u,room,ip,port,r):
 s16=lambda x:(lambda b:struct.pack(">H",len(b))+b)(x.encode())
 b=bytes.fromhex("feffff7f04b50001")+s16(UUID)+s16(dev(r)[:42])+s16(dev(r)[42:]+"_"+str(room))+s16(str(u))+b"\0"*4+struct.pack(">H",s)+s16("0.0.0.0")+s16(ip)+b"\0\0"+struct.pack(">H",port)+struct.pack(">I",int(time.time()*1000)&0xffffffff)+b"\0"*4
 return fr(b)
def observe_voice_packet(o):
 global ROOM,SQUAD
 def val(x):
  while isinstance(x,dict) and "data" in x:x=x["data"]
  return x
 def walk(x):
  if isinstance(x,dict):
   f=val(x.get("5"))
   if isinstance(f,dict):
    sid=val(f.get("1") or x.get("1"))
    for k in ("14","31","33","17","16","20"):
     rid=val(f.get(k))
     if sid and rid:return str(sid),str(rid)
   for v in x.values():
    z=walk(v)
    if z:return z
  if isinstance(x,list):
   for v in x:
    z=walk(v)
    if z:return z
  return None
 z=walk(o)
 if z:
  sid,rid=z
  for p in ("VN_","BB_","IDC1_"):
   if rid.startswith(p):rid=rid[len(p):]
  if rid.isdigit():
   if ROOM!=rid:print("[MUSIC] Team Voice room detected:",rid)
   ROOM,SQUAD=rid,sid
   return True
 return False

def rv(b,p):
 n=s=0
 while p<len(b):
  x=b[p];p+=1;n|=(x&127)<<s
  if not x&128:return n,p
  s+=7
 raise ValueError()
def dec(b):
 o={};p=0
 while p<len(b):
  t,p=rv(b,p);f,w=t>>3,t&7
  if w==0:v,p=rv(b,p)
  elif w==2:
   n,p=rv(b,p);raw=b[p:p+n];p+=n
   try:q=raw.decode();v=q if q.isprintable() else raw
   except:v=raw
  else:raise ValueError()
  o[f]=v
 return o
async def readp(r,t=8):
 h=await asyncio.wait_for(r.readexactly(4),t);n=struct.unpack(">I",h)[0]
 if not 0<n<65536:raise ValueError("bad voice frame")
 b=await asyncio.wait_for(r.readexactly(n),t)
 return {"bin":b} if b[:4]==bytes.fromhex("feffff7f") else dec(b)
class UDP(asyncio.DatagramProtocol):
 def __init__(self,ip,p,s):self.ip,self.p,self.s=ip,p,s;self.ssrc=random.getrandbits(32);self.seq=random.getrandbits(16);self.ts=random.randint(0x10000000,0x3fffffff);self.q=[];self.paused=False;self.ev=asyncio.Event();self.running=False
 def connection_made(self,t):self.t=t
 def datagram_received(self,d,a):
  if d[:1]==b"q":self.ev.set()
 async def start(self):
  loop=asyncio.get_running_loop();self.t,_=await loop.create_datagram_endpoint(lambda:self,remote_addr=(self.ip,self.p))
  for _ in range(3):
   self.t.sendto(b"q\0\0\0"+bytes.fromhex("e4060000")+struct.pack(">II",TOKEN,self.s))
   try:await asyncio.wait_for(self.ev.wait(),1);break
   except asyncio.TimeoutError:pass
  self.running=True;self.task=asyncio.create_task(self.loop())
 async def loop(self):
  nxt=time.monotonic()
  while self.running:
   f=b"\x48" if self.paused or not self.q else self.q.pop(0)
   self.t.sendto(b"\x41\x6f"+struct.pack(">HIII",self.seq&65535,self.ts&0xffffffff,self.ssrc,self.s)+f);self.seq=(self.seq+1)&65535;self.ts=(self.ts+960)&0xffffffff;nxt+=.02;await asyncio.sleep(max(0,nxt-time.monotonic()))
 async def stop(self):
  self.running=False
  if getattr(self,"task",None):self.task.cancel()
  if getattr(self,"t",None):self.t.close()
  self.q.clear()
async def voice(room,uid,r):
 global VOICE
 w=u=keep=None
 try:
  red=None
  for h,p in DISPATCH:
   try:
    rr,ww=await asyncio.wait_for(asyncio.open_connection(h,p),8);ww.write(server(room,r));await ww.drain();x=await readp(rr);ww.close()
    if isinstance(x.get(1),str) and isinstance(x.get(2),int):red=(x[1],x[2]);break
   except Exception:pass
  if not red:raise RuntimeError("voice dispatcher unavailable")
  ip,port=red;rr,w=await asyncio.wait_for(asyncio.open_connection(ip,port),8);w.write(auth(room,uid,r));await w.drain();a=await readp(rr);s,up=a.get(3),a.get(2)
  if not isinstance(s,int) or not isinstance(up,int):raise RuntimeError("voice auth rejected")
  u=UDP(ip,up,s);await u.start();await asyncio.sleep(1);w.write(ping(s,r)+binp(s,uid,room,ip,port,r)+type30(s,room,r)+joins(s,uid,room,r)+allp(s,room,r)+binp(s,uid,room,ip,port,r));await w.drain();VOICE=u
  async def pinger():
   while not w.is_closing():await asyncio.sleep(5);w.write(ping(s,r));await w.drain()
  keep=asyncio.create_task(pinger())
  while True:await readp(rr,30)
 finally:
  if keep:keep.cancel()
  if u:await u.stop()
  if VOICE is u:VOICE=None
  if w:w.close()
async def ensure(u,r,send):
 global VTASK
 if VOICE and VOICE.running:return True
 if not ROOM:await send("[FFFF00]Team Voice room not detected. Bot must be in a squad.");return False
 if not VTASK or VTASK.done():VTASK=asyncio.create_task(voice(ROOM,int(u),r))
 for _ in range(40):
  if VOICE and VOICE.running:return True
  if VTASK.done():break
  await asyncio.sleep(.25)
 await send("[FF0000]Voice connection failed; check hosting logs.");return False
async def opus(path):
 p=await asyncio.create_subprocess_exec("ffmpeg","-loglevel","error","-i",str(path),"-vn","-ac","1","-ar","48000","-af",f"volume={VOL}","-c:a","libopus","-application","audio","-frame_duration","20","-b:a","64k","-f","ogg","pipe:1",stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE);b,e=await p.communicate()
 if p.returncode:raise RuntimeError(e.decode(errors="ignore")[:120])
 out=[];cur=b"";i=0
 while i+27<=len(b) and b[i:i+4]==b"OggS":
  n=b[i+26];seg=b[i+27:i+27+n];q=i+27+n
  for z in seg:
   cur+=b[q:q+z];q+=z
   if z<255:out.append(cur);cur=b""
  i=q
 return out[2:]
async def search(q):
 p=await asyncio.create_subprocess_exec("yt-dlp","--dump-single-json","--flat-playlist","--no-warnings","ytsearch5:"+q,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE);b,e=await p.communicate()
 if p.returncode:raise RuntimeError()
 return [{"id":x.get("id"),"title":x.get("title","Unknown"),"url":"https://www.youtube.com/watch?v="+str(x.get("id"))} for x in json.loads(b).get("entries",[]) if x]
async def play(t,u,r,send):
 global CURRENT
 if not await ensure(u,r,send):return
 f=CACHE/(str(t["id"])+".%(ext)s");p=await asyncio.create_subprocess_exec("yt-dlp","-f","bestaudio/best","--no-playlist","-o",str(f),t["url"],stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE);_,e=await p.communicate()
 if p.returncode:raise RuntimeError()
 files=list(CACHE.glob(str(t["id"])+".*"))
 if not files:raise RuntimeError()
 path=files[0]
 try:
  CURRENT=t;VOICE.q.extend(await opus(path))
  while VOICE and VOICE.running and VOICE.q:await asyncio.sleep(.25)
 finally:
  CURRENT=None
  try:path.unlink()
  except:pass
async def handle_music_command(cmd,uid,chat_id,chat_type,region,send):
 global SEARCH,QUEUE,PTASK,VOL,CURRENT,ROOM,VTASK,VOICE
 s=cmd.strip();lo=s.lower()
 if lo.startswith("/search"):
  query=s[len("/search"):].strip()
  if not query:await send("[FFFF00]Usage: /search <song name>");return True
  try:
   a=await search(query);SEARCH[str(chat_id)]=a[:5]
   await send("[FFFF00]Search results:\\n"+"\\n".join(f"[FFFFFF]!{i}. {x['title'][:42]}" for i,x in enumerate(SEARCH[str(chat_id)],1))+"\\n[00FF00]Reply !1 to !5 (or 1 to 5) to play")
  except Exception:await send("[FF0000]Search failed; check logs.")
  return True
 if (s in ("1","2","3","4","5") or (len(s)==2 and s[0]=="!" and s[1] in "12345")) and str(chat_id) in SEARCH:
  a=SEARCH.pop(str(chat_id));i=int(s[-1])-1
  if i<len(a):
   QUEUE.append(a[i]);PLAYLIST.append(a[i]);await send("[00FF00]Queued: "+a[i]["title"][:45])
   if not PTASK or PTASK.done():
    async def worker():
     while QUEUE:
      t=QUEUE.pop(0)
      try:await play(t,uid,region,send)
      except Exception as e:print("[MUSIC] playback:",e);await send("[FF0000]Playback failed.")
    PTASK=asyncio.create_task(worker())
  else:await send("[FF0000]Invalid search result number.")
  return True
 if lo.startswith("/musicjoin") or lo.startswith("/connect"):
  prefix="/musicjoin" if lo.startswith("/musicjoin") else "/connect"
  code=s[len(prefix):].strip()
  for prefix in ("VN_","BB_","IDC1_"):
   if code.upper().startswith(prefix):code=code[len(prefix):]
  if not code.isdigit():await send("[FFFF00]Usage: /musicjoin <teamcode>");return True
  if VOICE:await VOICE.stop()
  if VTASK and not VTASK.done():
   VTASK.cancel()
   await asyncio.gather(VTASK,return_exceptions=True)
  ROOM=code
  try:
   ok=await ensure(uid,region,send)
   await send("[00FF00]Connected to voice room." if ok else "[FF0000]Could not connect to that voice room.")
  except Exception as e:
   print("[MUSIC] join failed:",e);await send("[FF0000]Voice connection failed.")
  return True
 if lo=="/status":
  state="Playing: "+CURRENT["title"] if CURRENT else ("Paused" if VOICE and VOICE.paused else ("Voice connected / idle" if VOICE and VOICE.running else "Stopped"))
  await send("[00FF00]Music status: "+state+" | Queue: "+str(len(QUEUE))+" | Volume: "+str(int(VOL*100))+"%")
  return True
 if lo=="/play" or lo.startswith("/play "):
  if lo.startswith("/play ") and lo[6:].strip().isdigit():
   n=int(lo[6:].strip())-1
   if n<0 or n>=len(PLAYLIST):await send("[FF0000]Invalid playlist number.");return True
   QUEUE.append(PLAYLIST[n])
  if not QUEUE:await send("[FFFF00]Use /search first.");return True
  if not PTASK or PTASK.done():
   async def worker():
    while QUEUE:
     t=QUEUE.pop(0)
     try:await play(t,uid,region,send)
     except Exception as e:print("[MUSIC] playback:",e);await send("[FF0000]Playback failed.")
   PTASK=asyncio.create_task(worker())
  await send("[00FF00]Playback started.");return True
 if lo in ("/pause","/resume"):
  if not VOICE:await send("[FFFF00]No active audio.");return True
  VOICE.paused=lo=="/pause";await send("[00FF00]"+("Paused." if VOICE.paused else "Resumed."));return True
 if lo=="/stop":
  QUEUE.clear()
  if VOICE:VOICE.q.clear();VOICE.paused=False
  await send("[00FF00]Stopped.");return True
 if lo=="/skip":
  if VOICE:VOICE.q.clear()
  await send("[00FF00]Skipped.");return True
 if lo in ("/leave","/musicleave","/disconnect"):
  QUEUE.clear()
  if VOICE:await VOICE.stop()
  if VTASK and not VTASK.done():
   VTASK.cancel()
   await asyncio.gather(VTASK,return_exceptions=True)
  ROOM=None
  await send("[00FF00]Disconnected from Music Voice.");return True
 if lo=="/remove":
  if QUEUE:
   removed=QUEUE.pop(0);await send("[00FF00]Removed next track: "+removed["title"][:45])
  else:await send("[FFFF00]No upcoming track in queue.")
  return True
 if lo.startswith("/remove "):
  try:
   n=int(lo.split()[1])-1
   if n<0 or n>=len(PLAYLIST):raise ValueError()
   removed=PLAYLIST.pop(n);await send("[00FF00]Removed from playlist: "+removed["title"][:45])
  except Exception:await send("[FF0000]Usage: /remove <playlist number>")
  return True
 if lo=="/clear":
  QUEUE.clear();PLAYLIST.clear()
  if VOICE:VOICE.q.clear()
  await send("[00FF00]Queue and playlist cleared.");return True
 if lo=="/shuffle":
  random.shuffle(QUEUE)
  await send("[00FF00]Upcoming queue shuffled.");return True
 if lo=="/voice":
  state="Connected" if VOICE and VOICE.running else "Disconnected"
  await send("[00FF00]Voice: "+state+" | Room: "+str(ROOM or "Not set"));return True
 if lo=="/queue":await send("[FFFF00]Queue:\\n"+("\\n".join(x["title"][:45] for x in QUEUE) or "Empty"));return True
 if lo=="/playlist":await send("[FFFF00]Playlist:\\n"+("\\n".join(x["title"][:45] for x in PLAYLIST) or "Empty"));return True
 if lo in ("/np","/nowplaying"):await send("[00FF00]Now playing: "+(CURRENT["title"] if CURRENT else "Nothing"));return True
 if lo.startswith("/volume"):
  try:
   value=int(lo.split(maxsplit=1)[1])
   if not 0<=value<=500:raise ValueError()
   VOL=value/100
   await send(f"[00FF00]Volume set to {value}%")
  except Exception:await send("[FFFF00]Usage: /volume <0-500>")
  return True
 if lo.startswith("/volup") or lo.startswith("/voldown"):
  try:n=float(lo.split()[1])/100 if len(lo.split())>1 else .15
  except:n=.15
  VOL=max(0,min(5,VOL+(n if lo.startswith("/volup") else -n)));await send(f"[00FF00]Volume {int(VOL*100)}%");return True
 if lo.startswith("/say "):
  try:
   f=CACHE/("say_"+str(int(time.time()))+".mp3");p=await asyncio.create_subprocess_exec("edge-tts","--text",s[5:450],"--write-media",str(f),stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE);await p.communicate()
   if p.returncode:raise RuntimeError()
   if await ensure(uid,region,send):VOICE.q.extend(await opus(f))
   f.unlink(missing_ok=True);await send("[00FF00]Voice message sent.")
  except Exception:await send("[FF0000]TTS failed; check logs.")
  return True
 if lo=="/ping":await send("[00FF00]Music system ready.");return True
 if lo in ("/music","/musichelp"):await send("[FFFF00]MUSIC: /search <song>, !1-!5, /play [n], /queue, /playlist, /remove [n], /clear, /shuffle, /skip, /stop, /pause, /resume, /nowplaying. VOICE: /musicjoin or /connect <teamcode>, /musicleave or /disconnect, /voice, /status. AUDIO: /volume <0-500>, /volup [n], /voldown [n], /say <text>, /ping.");return True
 return False


# Main TCP application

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
