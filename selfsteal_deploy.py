#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selfsteal_deploy.py — развёртывание схемы Self-Steal «с нуля» на двух серверах.

Где запускать:
  • на вашем Mac/Linux — к обоим серверам скрипт подключится по SSH;
  • на отдельном VPS с Ubuntu — то же самое (рекомендуется внутри tmux/screen);
  • прямо на сервере 1 или сервере 2 (от root) — этот сервер настраивается локально,
    ко второму скрипт подключается по SSH.
    python3 selfsteal_deploy.py

Сервер 1 — входной (relay): на его IP указывает домен, он пробрасывает 80/443 на сервер 2.
Сервер 2 — основной: Nginx + сертификат, 3x-ui (Xray), выход в интернет, часовой пояс UTC.
Если сервер 1 в РФ — российские сайты, сервисы и банки (в т.ч. не в зоне .ru) и geoip:ru
уходят в интернет с IP сервера 1, остальной трафик — с сервера 2.

Профили для каждого пользователя: Reality, XHTTP, WARP, Hysteria2 — одной подпиской.
Лог (без паролей): ~/selfsteal-setup.log. Данные доступа: ~/selfsteal-credentials-<домен>.txt (права 600).
Ключи: --force (не проверять, что сервер 2 чистый), --ru-routing auto|on|off,
--resume (продолжить после сбоя с шага «Пользователи»).
"""
import os
import sys

if os.name == "nt":
    sys.exit("Скрипт запускается на macOS или Linux (в Windows — через WSL).")

VENV_DIR = os.path.expanduser("~/.selfsteal-venv")


def _bootstrap():
    try:
        import paramiko  # noqa: F401
        return
    except ImportError:
        pass
    import shutil as _sh
    import subprocess
    stage = os.environ.get("SELFSTEAL_BOOTSTRAPPED", "")
    if stage == "" and sys.platform.startswith("linux") and os.geteuid() == 0 and _sh.which("apt-get"):
        print("Ставлю python3-paramiko через apt ...")
        subprocess.run("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-paramiko", shell=True)
        os.execve(sys.executable, [sys.executable] + sys.argv, dict(os.environ, SELFSTEAL_BOOTSTRAPPED="apt"))
    if stage in ("", "apt"):
        import venv
        print("Ставлю paramiko в отдельное окружение ...")
        py = os.path.join(VENV_DIR, "bin", "python")
        try:
            if not os.path.exists(py):
                _sh.rmtree(VENV_DIR, ignore_errors=True)
                venv.create(VENV_DIR, with_pip=True)
        except Exception as e:
            sys.exit(f"Не удалось создать окружение Python ({e}). На Ubuntu/Debian выполните: "
                     "apt install -y python3-venv python3-pip")
        if subprocess.run([py, "-m", "pip", "install", "--quiet", "paramiko"]).returncode != 0:
            sys.exit("pip не смог установить paramiko (проверьте интернет).")
        os.execve(py, [py] + sys.argv, dict(os.environ, SELFSTEAL_BOOTSTRAPPED="venv"))
    sys.exit("Не удалось подключить paramiko. Выполните: python3 -m pip install paramiko")


_bootstrap()

import argparse  # noqa: E402
import base64  # noqa: E402
import getpass  # noqa: E402
import json  # noqa: E402
import pty  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import select  # noqa: E402
import shlex  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import string  # noqa: E402
import subprocess  # noqa: E402
import termios  # noqa: E402
import time  # noqa: E402
import tty  # noqa: E402
import urllib.parse  # noqa: E402
import uuid  # noqa: E402

import paramiko  # noqa: E402

LOG_PATH = os.path.expanduser("~/selfsteal-setup.log")
APT_ENV = "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1; "
APT_UP = "apt-get -y -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef "
XHTTP_PORT, WARP_PORT, SUB_PORT, NGINX_PORT = 2024, 2025, 2096, 9443
IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
ALNUM = string.ascii_letters + string.digits
SECRETS = set()
RESULT_MARK = "@@RESULT@@"
SS_METHOD = "2022-blake3-aes-128-gcm"
# Российские сервисы, которые идут через сервер 1. Зоны .ru/.su/.рф/.moscow/.москва покрываются целиком,
# ниже — крупные сервисы и банки на других доменах. Список можно свободно дополнять.
RU_DOMAINS = [
    "domain:ru", "domain:su", "domain:xn--p1ai", "domain:moscow", "domain:xn--80adxhks",
    # Яндекс
    "domain:yandex.com", "domain:yandex.net", "domain:yandex.by", "domain:yandex.kz", "domain:yandex.uz",
    "domain:yastatic.net", "domain:yandexcloud.net", "domain:yadi.sk",
    # VK и Одноклассники
    "domain:vk.com", "domain:vk.me", "domain:vk.cc", "domain:vk-cdn.net", "domain:vkuser.net",
    "domain:vkuseraudio.net", "domain:userapi.com", "domain:mycdn.me",
    # банки и платежи
    "domain:sberbank.com", "domain:qiwi.com", "domain:wmtransfer.com",
    # маркетплейсы, карты, видео
    "domain:wbstatic.net", "domain:avito.st", "domain:2gis.com",
    "domain:okko.tv", "domain:more.tv", "domain:premier.one", "domain:smotreshka.tv",
]
RU_GEOSITE_CANDIDATES = ("category-ru", "category-gov-ru", "ru-available-only-inside")

# ───────────────────────── скрипты, которые выполняются на серверах ─────────────────────────

PANEL_PY = r'''
import json, re, sys, http.cookiejar, urllib.request, urllib.parse, urllib.error
args = json.load(open(sys.argv[1]))
base = args["base"].rstrip("/")
origin = re.match(r"https?://[^/]+", base).group(0)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
state = {"csrf": ""}
HDR = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) selfsteal", "Accept": "application/json, text/plain, */*",
       "X-Requested-With": "XMLHttpRequest", "Origin": origin, "Referer": base + "/"}
META = re.compile(r'<meta name="csrf-token"[^>]*content="([^"]+)"')
def req(method, path, data=None, ctype=None):
    h = dict(HDR)
    h["X-CSRF-Token"] = state["csrf"]
    if ctype:
        h["Content-Type"] = ctype
    r = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with opener.open(r, timeout=40) as x:
            return x.status, x.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:
        return 0, str(e)
def res_of(st, body):
    try:
        d = json.loads(body)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    return {"success": False, "http": st, "msg": "HTTP %s, ответ не JSON: %s" % (st, body[:160].replace("\n", " "))}
def out(o):
    print("@@RESULT@@" + json.dumps(o))
    sys.exit(0)
def grab(path):
    st, body = req("GET", path)
    m = META.search(body)
    return m.group(1) if m else None
def post(path, obj):
    data = json.dumps(obj).encode()
    st, body = req("POST", path, data, "application/json")
    if st in (401, 403, 419):
        tok = grab("/panel/") or grab("/")
        if tok and tok != state["csrf"]:
            state["csrf"] = tok
            st, body = req("POST", path, data, "application/json")
    return res_of(st, body)
tok = grab("/")
if not tok:
    out({"ok": False, "error": "no_csrf"})
state["csrf"] = tok
st, body = req("POST", "/login", urllib.parse.urlencode({"username": args["user"], "password": args["pass"]}).encode(), "application/x-www-form-urlencoded")
if not res_of(st, body).get("success"):
    out({"ok": False, "error": "login_failed", "http": st})
results = []
for o in args["ops"]:
    if o["op"] == "list":
        st, body = req("GET", "/panel/api/inbounds/list")
        results.append(res_of(st, body))
    elif o["op"] == "add":
        last = {"success": False, "msg": "нет payload"}
        for i, pl in enumerate(o.get("payloads") or [o.get("payload")]):
            last = post("/panel/api/inbounds/add", pl)
            if last.get("success"):
                last["used"] = i
                break
        if not last.get("success"):
            probe = {"remark": "ss-probe", "enable": True, "listen": "127.0.0.1", "port": 29999, "protocol": "vless",
                     "settings": {"clients": [], "decryption": "none", "encryption": "none"},
                     "streamSettings": {"network": "tcp", "security": "none"}, "sniffing": {"enabled": False}}
            pr = post("/panel/api/inbounds/add", probe)
            if pr.get("success"):
                try:
                    req("POST", "/panel/api/inbounds/del/%d" % pr["obj"]["id"])
                except Exception:
                    pass
                last["diag"] = "минимальный тестовый инбаунд создаётся нормально: панель отвергает именно наш payload"
            else:
                last["diag"] = "минимальный тестовый инбаунд тоже не создаётся (%s): проблема в сессии/CSRF/доступе, а не в payload" % pr.get("msg")
        results.append(last)
    elif o["op"] == "del":
        st, body = req("POST", "/panel/api/inbounds/del/%d" % o["id"])
        results.append(res_of(st, body))
out({"ok": True, "results": results})
'''

DB_PY = r'''
import json, shutil, sqlite3, sys, time

def apply(args, db):
    shutil.copy(db, db + ".selfsteal." + str(int(time.time())))
    con = sqlite3.connect(db)
    cur = con.cursor()
    cols = [r[1] for r in cur.execute("PRAGMA table_info(settings)")]
    if "key" not in cols or "value" not in cols:
        return {"ok": False, "error": "таблица settings: %s" % cols}
    def setv(k, v):
        cur.execute("UPDATE settings SET value=? WHERE key=?", (v, k))
        if cur.rowcount == 0:
            cur.execute("INSERT INTO settings(key, value) VALUES(?, ?)", (k, v))
    for k, v in (args.get("set") or {}).items():
        setv(k, v)
    res = {"ok": True}
    t = args.get("template")
    if t:
        row = cur.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
        if not row:
            res = {"ok": False, "error": "в базе нет xrayTemplateConfig"}
        else:
            tpl = json.loads(row[0])
            routing = tpl.setdefault("routing", {})
            rules = routing.setdefault("rules", [])
            tags = set(t.get("managed_tags") or [])
            for ob in t.get("outbounds") or []:
                tags.add(ob["tag"])
            tpl["outbounds"] = [o for o in tpl.get("outbounds", []) if o.get("tag") not in tags]
            tpl["outbounds"] += t.get("outbounds") or []
            rules[:] = [r for r in rules if r.get("outboundTag") not in tags]
            for r in reversed(t.get("front") or []):
                rules.insert(0, r)
            rules.extend(t.get("back") or [])
            if t.get("domain_strategy"):
                routing["domainStrategy"] = t["domain_strategy"]
            tag = t.get("strip_geosite")
            if tag:
                for r in rules:
                    if r.get("outboundTag") == tag and r.get("domain"):
                        r["domain"] = [d for d in r["domain"] if not d.startswith(("geosite:", "ext:"))]
            setv("xrayTemplateConfig", json.dumps(tpl, indent=2))
    con.commit()
    con.close()
    return res

if __name__ == "__main__":
    a = json.load(open(sys.argv[1]))
    print("@@RESULT@@" + json.dumps(apply(a, a.get("db", "/etc/x-ui/x-ui.db"))))
'''

RELAY_PY = r'''
import json, os, re, shutil, subprocess, sys

def rewrite(s, main, local):
    s = re.sub(r"# BEGIN selfsteal.*?# END selfsteal\n", "", s, flags=re.S)
    s = re.sub(r"(?ms)^\*nat\b.*?^COMMIT[ \t]*\n", "", s)
    s = re.sub(r"(?ms)^\*mangle\b.*?^COMMIT[ \t]*\n", "", s)
    nat = ["*nat", ":PREROUTING ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]"]
    for proto, port in (("tcp", 80), ("tcp", 443), ("udp", 443)):
        nat.append("-A PREROUTING -p %s --dport %d -j DNAT --to-destination %s" % (proto, port, main))
        nat.append("-A POSTROUTING -p %s -d %s --dport %d -j SNAT --to-source %s" % (proto, main, port, local))
    nat += ["COMMIT", "",
            "*filter", ":FORWARD ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
            "-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A FORWARD -d %s -j ACCEPT" % main,
            "-A FORWARD -s %s -j ACCEPT" % main,
            "COMMIT", "",
            "*mangle", ":FORWARD ACCEPT [0:0]",
            "-A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "COMMIT", ""]
    return "# BEGIN selfsteal\n" + "\n".join(nat) + "\n# END selfsteal\n" + s

def main_():
    a = json.load(open(sys.argv[1]))
    main = a["main_ip"]
    r = subprocess.run(["ip", "-4", "route", "get", main], capture_output=True, text=True).stdout
    m = re.search(r"src (\S+)", r)
    if not m:
        return {"ok": False, "error": "не определён локальный IP для маршрута до %s" % main}
    local = m.group(1)
    p = "/etc/ufw/before.rules"
    if not os.path.exists(p + ".selfsteal.bak"):
        shutil.copy(p, p + ".selfsteal.bak")
    s = open(p).read()
    open(p, "w").write(rewrite(s, main, local))
    d = "/etc/default/ufw"
    t = open(d).read()
    open(d, "w").write(re.sub(r'DEFAULT_FORWARD_POLICY="[A-Z]+"', 'DEFAULT_FORWARD_POLICY="ACCEPT"', t))
    open("/etc/sysctl.d/99-selfsteal-forward.conf", "w").write("net.ipv4.ip_forward = 1\n")
    return {"ok": True, "local_ip": local}

if __name__ == "__main__":
    print("@@RESULT@@" + json.dumps(main_()))
'''

WARP_PY = r'''
import base64, json, socket, subprocess, sys, time, urllib.request

def sh(cmd, inp=None):
    return subprocess.run(cmd, input=inp, capture_output=True, text=True).stdout.strip()

def register():
    priv = sh(["wg", "genkey"])
    pub = sh(["wg", "pubkey"], priv)
    if not priv or not pub:
        return {"ok": False, "error": "wg genkey/pubkey не сработали (нет wireguard-tools?)"}
    body = json.dumps({"key": pub, "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
                       "type": "PC", "model": "x-ui", "name": socket.gethostname()}).encode()
    req = urllib.request.Request("https://api.cloudflareclient.com/v0a2158/reg", data=body,
                                 headers={"Content-Type": "application/json",
                                          "CF-Client-Version": "a-7.21-0721",
                                          "User-Agent": "okhttp/3.12.1"})
    try:
        resp = json.load(urllib.request.urlopen(req, timeout=30))
        cfg = resp["config"]
        addr = cfg["interface"]["addresses"]
        reserved = list(base64.b64decode(cfg["client_id"]))[:3]
        peer = cfg["peers"][0]
    except Exception as e:
        return {"ok": False, "error": "регистрация WARP не удалась: %s" % e}
    outbound = {"tag": "warp", "protocol": "wireguard", "settings": {
        "mtu": 1280, "secretKey": priv,
        "address": [addr["v4"] + "/32", addr["v6"] + "/128"],
        "workers": 2, "domainStrategy": "ForceIP", "reserved": reserved,
        "peers": [{"publicKey": peer["public_key"], "allowedIPs": ["0.0.0.0/0", "::/0"],
                   "endpoint": "engage.cloudflareclient.com:2408"}],
        "noKernelTun": False}}
    return {"ok": True, "outbound": outbound}

if __name__ == "__main__":
    print("@@RESULT@@" + json.dumps(register()))
'''

NGINX_TMPL = """server {
    listen 127.0.0.1:@NGX@ ssl http2 proxy_protocol;
    server_name @DOMAIN@;

    ssl_certificate     /etc/letsencrypt/live/@DOMAIN@/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/@DOMAIN@/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    root /var/www/site;
    index index.html;

    location @XPATH@ {
        proxy_pass http://127.0.0.1:@XPORT@;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        client_max_body_size 0;
        client_body_timeout 1h;
    }

    location @WPATH@ {
        proxy_pass http://127.0.0.1:@WPORT@;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        client_max_body_size 0;
        client_body_timeout 1h;
    }

    location @SPATH@ {
        proxy_pass http://127.0.0.1:@SPORT@;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
"""

STUB_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Personal page</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:12vh auto;padding:0 1rem;color:#222}
h1{font-weight:600}p{line-height:1.6;color:#555}</style></head>
<body><h1>Welcome</h1><p>This is a small personal page. Content is coming soon.</p></body></html>
"""

# ───────────────────────── вспомогательные функции ─────────────────────────

C = {"g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "b": "\033[1m", "d": "\033[2m", "c": "\033[36m", "0": "\033[0m"}
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")


def strip_ansi(s):
    return ANSI.sub("", s).replace("\r", "")


def mask(t):
    for s in SECRETS:
        if s:
            t = t.replace(s, "***")
    return re.sub(r"(?i)((?:password|пароль)\s*[:=]\s*)\S+", r"\1***", t)


def log(t):
    try:
        fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(mask(t).rstrip("\n") + "\n")
    except OSError:
        pass


def say(m=""):
    print(m)
    log(m)


def step(n, title):
    say(f"\n{C['b']}{C['c']}━━ Шаг {n}. {title}{C['0']}")


def ok(m):
    say(f"{C['g']}✔{C['0']} {m}")


def warn(m):
    say(f"{C['y']}!{C['0']} {m}")


def fail(m):
    say(f"{C['r']}✘{C['0']} {m}")


def die(m):
    fail(m)
    say(f"Подробности в логе: {LOG_PATH}")
    sys.exit(1)


def rand_alnum(n):
    return "".join(secrets.choice(ALNUM) for _ in range(n))


def rand_hex(n):
    return secrets.token_hex((n + 1) // 2)[:n]


def ask(prompt, default=None, check=None, err="Некорректное значение, попробуйте ещё раз."):
    while True:
        v = input(prompt + (f" [{default}]" if default else "") + ": ").strip()
        if not v and default is not None:
            v = default
        if v and (check is None or check(v)):
            return v
        print(err)


def confirm(prompt, default=True):
    d = "Y/n" if default else "y/N"
    while True:
        v = input(f"{prompt} [{d}]: ").strip().lower()
        if not v:
            return default
        if v in ("y", "yes", "д", "да"):
            return True
        if v in ("n", "no", "н", "нет"):
            return False


def flag_emoji(code):
    if not re.fullmatch(r"[A-Z]{2}", code or ""):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)


def parse_ssh(line):
    m = re.match(r"^\s*(?:ssh\s+)?(?:-p\s*(\d+)\s+)?([A-Za-z0-9._-]+)@([A-Za-z0-9._:-]+)\s*(?:-p\s*(\d+))?\s*$", line)
    if not m:
        return None
    port = int(m.group(1) or m.group(4) or 22)
    return m.group(2), m.group(3), port


def dns_ips(domain):
    ips = set()
    if shutil.which("dig"):
        r = subprocess.run(["dig", "+short", "+time=3", "+tries=1", "A", domain, "@1.1.1.1"],
                           capture_output=True, text=True)
        ips |= {x.strip() for x in r.stdout.splitlines() if re.fullmatch(IPV4, x.strip())}
    if not ips:
        try:
            ips = {r[4][0] for r in socket.getaddrinfo(domain, None, socket.AF_INET)}
        except OSError:
            pass
    return ips


def has_aaaa(domain):
    try:
        return bool(socket.getaddrinfo(domain, None, socket.AF_INET6))
    except OSError:
        return False


def http_code(url):
    r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20", url],
                       capture_output=True, text=True)
    return r.stdout.strip() or "000"


def b64_text(s):
    s = s.strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")
    except Exception:
        return s


def analyze_links(links, domain):
    summary, problems = [], []
    for ln in links:
        ln = ln.strip()
        if "://" not in ln:
            continue
        u = urllib.parse.urlsplit(ln)
        q = urllib.parse.parse_qs(u.query)
        host, _, port = u.netloc.rsplit("@", 1)[-1].rpartition(":")
        typ = (q.get("type") or [""])[0]
        sec = (q.get("security") or [""])[0]
        name = urllib.parse.unquote(u.fragment)
        kind = "hysteria2" if u.scheme.startswith("hy") else (typ or u.scheme)
        summary.append(f"{name or kind}: {kind}, {sec or '-'}, {host}:{port}")
        if typ == "xhttp" and (host != domain or port != "443" or sec != "tls"):
            problems.append(name or kind)
    return summary, problems


def relay_proxy_config(port, key):
    return json.dumps({"log": {"loglevel": "warning"},
                       "inbounds": [{"listen": "0.0.0.0", "port": port, "protocol": "shadowsocks",
                                     "settings": {"method": SS_METHOD, "password": key, "network": "tcp,udp"}}],
                       "outbounds": [{"protocol": "freedom", "tag": "direct"}]}, indent=2)


def ru_outbound(ip, port, key, flat=False):
    srv = {"address": ip, "port": port, "method": SS_METHOD, "password": key}
    return {"tag": "ru-relay", "protocol": "shadowsocks", "settings": srv if flat else {"servers": [srv]}}


def ru_rules(geo):
    return [{"type": "field", "domain": list(RU_DOMAINS) + list(geo), "outboundTag": "ru-relay"},
            {"type": "field", "ip": ["geoip:ru"], "outboundTag": "ru-relay"}]


def read_paste():
    """Читает вставленный текст без лимита длины строки терминала; конец — пауза после вставки."""
    if not sys.stdin.isatty():
        return sys.stdin.read()
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    termios.tcflush(fd, termios.TCIFLUSH)
    data, last = b"", None
    try:
        tty.setcbreak(fd)
        while True:
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
                last = time.time()
            elif last is not None and data.strip() and time.time() - last >= 2.5:
                break
            if len(data) > 2_000_000:
                break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    text = data.decode("utf-8", "replace")
    text = re.sub(r"\x1b\[20[01]~", "", text).replace("\r\n", "\n").replace("\r", "\n")
    return text.strip() + "\n"


class CmdError(Exception):
    def __init__(self, rc, out, cmd=""):
        super().__init__(f"код {rc}: {cmd}")
        self.rc, self.out, self.cmd = rc, out, cmd


class Server:
    def __init__(self, label, user, host, port, password):
        self.label, self.user, self.host, self.port, self.password = label, user, host, port, password
        self.cli = None
        self.ip = ""
        self.local = False
        SECRETS.add(password)

    def connect(self, wait=0):
        deadline = time.time() + wait
        while True:
            try:
                self.cli = paramiko.SSHClient()
                self.cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                self.cli.connect(self.host, port=self.port, username=self.user, password=self.password,
                                 timeout=15, banner_timeout=30, auth_timeout=30,
                                 allow_agent=False, look_for_keys=False)
                self.cli.get_transport().set_keepalive(20)
                return
            except paramiko.AuthenticationException:
                raise
            except Exception:
                if time.time() >= deadline:
                    raise
                time.sleep(10)

    def close(self):
        try:
            self.cli.close()
        except Exception:
            pass

    def _emit(self, ln, show, log_output, out):
        ln = strip_ansi(ln).rstrip()
        if not ln:
            return
        out.append(ln)
        if log_output:
            log("  " + ln)
        if show:
            print(f"{C['d']}    │ {ln[:118]}{C['0']}")

    def run(self, cmd, check=True, show=True, timeout=3600, log_output=True):
        log(f"$ [{self.label}] {cmd}")
        chan = self.cli.get_transport().open_session()
        chan.set_combine_stderr(True)
        chan.exec_command("bash -lc " + shlex.quote(cmd))
        out, pending, t0 = [], "", time.time()
        while True:
            got = False
            while chan.recv_ready():
                pending += chan.recv(32768).decode("utf-8", "replace")
                got = True
            if pending:
                pending = pending.replace("\r\n", "\n").replace("\r", "\n")
                *lines, pending = pending.split("\n")
                for ln in lines:
                    self._emit(ln, show, log_output, out)
            if not got:
                if chan.exit_status_ready() and not chan.recv_ready():
                    break
                if time.time() - t0 > timeout:
                    chan.close()
                    raise CmdError(124, "\n".join(out), cmd)
                time.sleep(0.05)
        while chan.recv_ready():
            pending += chan.recv(32768).decode("utf-8", "replace")
        for ln in pending.replace("\r", "\n").split("\n"):
            self._emit(ln, show, log_output, out)
        rc = chan.recv_exit_status()
        text = "\n".join(out)
        if check and rc != 0:
            raise CmdError(rc, text, cmd)
        return rc, text

    def sh(self, cmd):
        return self.run(cmd, check=False, show=False, log_output=False)[1].strip()

    def run_interactive(self, cmd, rules, timeout=900, idle=6):
        log(f"$ [{self.label}] (interactive) {cmd}")
        chan = self.cli.get_transport().open_session()
        chan.get_pty(width=200, height=50)
        chan.exec_command("bash -lc " + shlex.quote(cmd))
        text, recent, last, t0 = "", "", time.time(), time.time()
        while True:
            got = False
            while chan.recv_ready():
                d = chan.recv(8192).decode("utf-8", "replace")
                got = True
                text += d
                recent += d
                for ln in strip_ansi(d.replace("\r", "\n")).split("\n"):
                    if ln.strip():
                        print(f"{C['d']}    │ {ln.rstrip()[:118]}{C['0']}")
                        log("  " + ln.rstrip())
            if got:
                last = time.time()
            clean = strip_ansi(recent)
            answered = False
            for pat, ans in rules:
                if re.search(pat, clean, re.I | re.S):
                    chan.send(ans + "\n")
                    log(f"  >> ответ установщику: {ans}")
                    recent, answered, last = "", True, time.time()
                    break
            if not answered and not got and time.time() - last > idle and clean.strip():
                if clean.rstrip().endswith((":", "?", "]", ">")):
                    chan.send("\n")
                    log("  >> неизвестный вопрос, отправлен Enter (значение по умолчанию)")
                    recent, last = "", time.time()
            if chan.exit_status_ready() and not chan.recv_ready():
                break
            if time.time() - t0 > timeout:
                chan.close()
                raise CmdError(124, strip_ansi(text), cmd)
            time.sleep(0.1)
        return chan.recv_exit_status(), strip_ansi(text)

    def put(self, path, content, mode=0o644):
        data = content.encode() if isinstance(content, str) else content
        sftp = self.cli.open_sftp()
        try:
            with sftp.file(path, "wb") as f:
                f.write(data)
            sftp.chmod(path, mode)
        finally:
            sftp.close()

    def pycall(self, code, args):
        base = "/tmp/.ss_" + rand_hex(8)
        self.put(base + ".py", code, 0o600)
        self.put(base + ".json", json.dumps(args), 0o600)
        rc, out = self.run(f"python3 {base}.py {base}.json; r=$?; rm -f {base}.py {base}.json; exit $r",
                           check=False, show=False, log_output=False)
        found = re.findall(RESULT_MARK + r"(.*)", out)
        if not found:
            log("  pycall без результата: " + out[-500:])
            raise CmdError(rc, out[-800:], "pycall")
        return json.loads(found[-1])

    def listening(self, proto, port):
        flag = "t" if proto == "tcp" else "u"
        out = self.sh(f"ss -H -{flag}ln")
        res = []
        for ln in out.splitlines():
            f = ln.split()
            if len(f) >= 4 and f[3].rsplit(":", 1)[-1] == str(port):
                res.append(f[3].rsplit(":", 1)[0])
        return res


class LocalServer(Server):
    """Сервер, на котором запущен сам скрипт: команды выполняются локально."""

    def __init__(self, label):
        super().__init__(label, "root", "", 22, "")
        self.local = True

    def connect(self, wait=0):
        return

    def close(self):
        return

    def run(self, cmd, check=True, show=True, timeout=3600, log_output=True):
        log(f"$ [{self.label}] {cmd}")
        p = subprocess.Popen(["bash", "-lc", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL)
        fd = p.stdout.fileno()
        out, pending, t0 = [], "", time.time()
        while True:
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                data = os.read(fd, 32768)
                if not data:
                    break
                pending += data.decode("utf-8", "replace")
                pending = pending.replace("\r\n", "\n").replace("\r", "\n")
                *lines, pending = pending.split("\n")
                for ln in lines:
                    self._emit(ln, show, log_output, out)
            if time.time() - t0 > timeout:
                p.kill()
                raise CmdError(124, "\n".join(out), cmd)
        for ln in pending.replace("\r", "\n").split("\n"):
            self._emit(ln, show, log_output, out)
        rc = p.wait()
        text = "\n".join(out)
        if check and rc != 0:
            raise CmdError(rc, text, cmd)
        return rc, text

    def run_interactive(self, cmd, rules, timeout=900, idle=6):
        log(f"$ [{self.label}] (interactive) {cmd}")
        pid, fd = pty.fork()
        if pid == 0:
            os.environ["COLUMNS"] = "200"
            os.execvp("bash", ["bash", "-lc", cmd])
        text, recent, last, t0 = "", "", time.time(), time.time()
        while True:
            got = False
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(fd, 8192)
                except OSError:
                    data = b""
                if not data:
                    break
                d = data.decode("utf-8", "replace")
                got = True
                text += d
                recent += d
                for ln in strip_ansi(d.replace("\r", "\n")).split("\n"):
                    if ln.strip():
                        print(f"{C['d']}    │ {ln.rstrip()[:118]}{C['0']}")
                        log("  " + ln.rstrip())
            if got:
                last = time.time()
            clean = strip_ansi(recent)
            answered = False
            for pat, ans in rules:
                if re.search(pat, clean, re.I | re.S):
                    os.write(fd, (ans + "\n").encode())
                    log(f"  >> ответ установщику: {ans}")
                    recent, answered, last = "", True, time.time()
                    break
            if not answered and not got and time.time() - last > idle and clean.strip():
                if clean.rstrip().endswith((":", "?", "]", ">")):
                    os.write(fd, b"\n")
                    log("  >> неизвестный вопрос, отправлен Enter (значение по умолчанию)")
                    recent, last = "", time.time()
            if time.time() - t0 > timeout:
                os.kill(pid, 9)
                raise CmdError(124, strip_ansi(text), cmd)
        _, status = os.waitpid(pid, 0)
        rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        return rc, strip_ansi(text)

    def put(self, path, content, mode=0o644):
        data = content.encode() if isinstance(content, str) else content
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, mode)


def wait_for(fn, timeout=60, interval=3):
    end = time.time() + timeout
    while True:
        v = fn()
        if v:
            return v
        if time.time() >= end:
            return v
        time.sleep(interval)


# ───────────────────────── основной сценарий ─────────────────────────

STATE_KEYS = ("domain", "email", "entry_ip", "xpath", "wpath", "spath", "panel",
              "ru_on", "ru_ob", "ru_port", "ru_geo")


class Deploy:
    def __init__(self, force=False, ru="auto", resume=False):
        self.force = force
        self.resume = resume
        self.args_ru = ru
        self.ru_on = False
        self.ru_ob = None
        self.ru_port = 0
        self.ru_geo = []
        self.reboot_local = False
        self.domain = self.email = self.entry_ip = ""
        self.relay = self.main = None
        self.flag = ""
        self.xpath = "/" + rand_hex(12)
        self.wpath = "/" + rand_hex(12)
        self.spath = "/s" + rand_hex(12) + "/"
        self.panel = {}
        self.users = []
        self.warp_ob = None
        self.checks = []
        self.new_pw = {}
        self.creds_path = ""

    # ── состояние для --resume ──
    def state_path(self):
        return os.path.expanduser(f"~/.selfsteal-state-{self.domain}.json")

    def save_state(self):
        fd = os.open(self.state_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({k: getattr(self, k) for k in STATE_KEYS}, f, ensure_ascii=False)

    def intro_resume(self):
        say(f"{C['b']}Продолжение установки (--resume){C['0']}: шаги 1–8 уже выполнены и пропускаются.")
        if not sys.stdin.isatty():
            die("Запустите скрипт в обычном терминале (нужен ввод с клавиатуры).")
        self.domain = ask("Домен, с которым запускали установку", check=lambda v: re.fullmatch(
            r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", v.lower()) is not None).lower()
        if not os.path.exists(self.state_path()):
            die(f"Не найден файл состояния {self.state_path()}: установка до этого места не доходила. "
                "Запустите скрипт без --resume.")
        data = json.load(open(self.state_path()))
        for k in STATE_KEYS:
            setattr(self, k, data.get(k, getattr(self, k, None)))
        SECRETS.add((self.panel or {}).get("pass", ""))
        self.creds_path = os.path.expanduser(f"~/selfsteal-credentials-{self.domain}.txt")
        self.force = True

    # ── 0. вступление, домен, DNS ──
    def intro(self):
        say(f"{C['b']}Self-Steal: развёртывание на двух серверах{C['0']}")
        say("Сервер 1 — входной (relay): на его IP будет указывать домен.")
        say("Сервер 2 — основной: Nginx, сертификат, 3x-ui, выход в интернет.")
        say("Нужны чистые серверы Ubuntu 22.04/24.04 или Debian 12 и root-доступ по паролю.\n")
        if not sys.stdin.isatty():
            die("Запустите скрипт в обычном терминале (нужен ввод с клавиатуры).")
        if os.environ.get("SSH_CONNECTION") and not (os.environ.get("TMUX") or os.environ.get("STY")):
            warn("Вы подключены по SSH без tmux/screen: при обрыве связи установка прервётся. "
                 "Лучше запустить `tmux` и повторить запуск.")
        self.domain = ask("Домен (например, example.com)", check=lambda v: re.fullmatch(
            r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", v.lower()) is not None).lower()
        self.entry_ip = ask("IPv4-адрес сервера 1 (входного)", check=lambda v: re.fullmatch(IPV4, v) is not None)
        self.email = input("E-mail для Let's Encrypt (можно оставить пустым): ").strip()
        self.creds_path = os.path.expanduser(f"~/selfsteal-credentials-{self.domain}.txt")

    def dns(self):
        step(1, "A-запись домена")
        say(f"Добавьте у регистратора (или в DNS-панели) A-запись:\n"
            f"    {C['b']}{self.domain}  →  {self.entry_ip}{C['0']}")
        say("AAAA-записи (IPv6) быть не должно. В Cloudflare — режим «DNS only» (серое облако).")
        input("Когда добавите, нажмите Enter для проверки... ")
        while True:
            ips = dns_ips(self.domain)
            if self.entry_ip in ips:
                ok(f"Запись найдена: {self.domain} → {self.entry_ip}")
                break
            if not ips:
                warn("Записи нет или она ещё не подгрузилась.")
            else:
                warn(f"Запись есть, но указывает на {', '.join(sorted(ips))}, а нужен {self.entry_ip}.")
            if input("Проверить ещё раз? Нажмите Enter (или введите q для выхода): ").strip().lower() == "q":
                sys.exit(0)
        if has_aaaa(self.domain):
            warn("У домена есть AAAA-запись (IPv6). Удалите её, иначе часть клиентов пойдёт мимо relay.")

    # ── 2. подключение ──
    def ask_server(self, n, label):
        while True:
            line = input(f"\nСервер {n} ({label}). Вставьте команду подключения, например ssh root@1.2.3.4: ")
            p = parse_ssh(line)
            if not p:
                print("Формат: ssh root@IP  (или ssh -p 2222 root@IP)")
                continue
            user, host, port = p
            pw = getpass.getpass(f"Пароль для {user}@{host}: ")
            srv = Server(label, user, host, port, pw)
            try:
                srv.connect()
            except paramiko.AuthenticationException:
                warn("Неверный пароль или вход по паролю отключён.")
                continue
            except Exception as e:
                warn(f"Не удалось подключиться: {e}")
                continue
            if srv.sh("id -u") != "0":
                warn("Нужен root (пользователь с uid 0).")
                srv.close()
                continue
            try:
                srv.ip = socket.gethostbyname(host)
            except OSError:
                srv.ip = host
            osr = srv.sh(". /etc/os-release; echo $ID $VERSION_ID")
            if osr not in ("ubuntu 22.04", "ubuntu 24.04", "debian 12"):
                warn(f"ОС «{osr}» не проверялась. Рекомендуются Ubuntu 22.04/24.04 или Debian 12.")
                if not confirm("Продолжить всё равно?", False):
                    srv.close()
                    continue
            ok(f"Подключено: {user}@{host} ({osr})")
            return srv

    def public_ip(self):
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            r = subprocess.run(["curl", "-4", "-fsS", "--max-time", "8", url], capture_output=True, text=True)
            if re.fullmatch(IPV4, r.stdout.strip()):
                return r.stdout.strip()
        return ask("Не удалось определить внешний IPv4 этого сервера. Введите его",
                   check=lambda v: re.fullmatch(IPV4, v) is not None)

    def make_local(self, label):
        if os.geteuid() != 0:
            die("Запуск прямо на сервере требует root: выполните скрипт от root (sudo -i).")
        srv = LocalServer(label)
        srv.ip = srv.host = self.public_ip()
        osr = srv.sh(". /etc/os-release; echo $ID $VERSION_ID")
        if osr not in ("ubuntu 22.04", "ubuntu 24.04", "debian 12"):
            warn(f"ОС «{osr}» не проверялась. Рекомендуются Ubuntu 22.04/24.04 или Debian 12.")
            if not confirm("Продолжить всё равно?", False):
                sys.exit(0)
        ok(f"Этот сервер ({srv.ip}, {osr}) настраивается локально как «{label}»")
        return srv

    def connect(self):
        step(2, "Подключение к серверам")
        local_n = 0
        if sys.platform.startswith("linux") and os.geteuid() == 0:
            say("Скрипт запущен на Linux от root. Где он выполняется?")
            say("  1) на отдельной машине или VPS — к обоим серверам подключимся по SSH")
            say("  2) прямо на сервере 1 (входном) — он настраивается локально")
            say("  3) прямо на сервере 2 (основном) — он настраивается локально")
            local_n = {"1": 0, "2": 1, "3": 2}[ask("Ваш выбор", "1", lambda v: v in ("1", "2", "3"))]
        self.relay = (self.make_local("сервер 1 — входной") if local_n == 1
                      else self.ask_server(1, "сервер 1 — входной"))
        if self.relay.ip != self.entry_ip:
            die(f"IP сервера 1 ({self.relay.ip}) не совпадает с A-записью ({self.entry_ip}). "
                "Запустите скрипт заново и укажите правильный IP.")
        self.main = (self.make_local("сервер 2 — основной") if local_n == 2
                     else self.ask_server(2, "сервер 2 — основной"))
        if self.main.ip == self.relay.ip:
            die("Серверы 1 и 2 должны быть разными машинами.")
        clean = self.main.run("test -e /usr/local/x-ui -o -e /etc/nginx/conf.d/site.conf",
                              check=False, show=False)[0] != 0
        if not clean and not self.force:
            die("На сервере 2 уже есть 3x-ui или конфиг Nginx. Скрипт рассчитан на чистый сервер "
                "(переустановите ОС или запустите с --force).")

    # ── 3. обновление ──
    def update(self):
        step(3, "Обновление пакетов на обоих серверах")
        for s in (self.relay, self.main):
            say(f"→ {s.label}")
            s.run(APT_ENV + "apt-get update")
            s.run(APT_ENV + APT_UP + "upgrade", timeout=3600)
        need = [s for s in (self.relay, self.main)
                if s.run("test -f /var/run/reboot-required", check=False, show=False)[0] == 0]
        if not need:
            ok("Обновление завершено, перезагрузка не нужна.")
            return
        warn("Нужна перезагрузка серверов (обновилось ядро или системные библиотеки).")
        remote = [s for s in need if not s.local]
        if len(remote) != len(need):
            self.reboot_local = True
            warn("Сервер, на котором запущен скрипт, перезагрузите вручную после завершения установки (команда reboot).")
        if not remote:
            return
        say("Нужно перезагрузить сервера сейчас, подождать пару минут и подключиться к ним снова.")
        if not confirm("Перезагрузить сейчас? Скрипт сам подключится заново", True):
            warn("Перезагрузка пропущена, продолжаем без неё.")
            return
        for s in remote:
            s.run("nohup bash -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &", check=False, show=False)
        time.sleep(3)
        for s in remote:
            s.close()
        say("Серверы перезагружаются. Подождите пару минут, подключаюсь снова автоматически...")
        time.sleep(45)
        for s in remote:
            try:
                s.connect(wait=600)
            except Exception as e:
                die(f"Не удалось подключиться к {s.host} после перезагрузки: {e}")
            ok(f"{s.label}: подключение восстановлено")

    # ── 4. базовая настройка ──
    def base_server(self, s, packages):
        s.run(APT_ENV + "apt-get install -y " + packages, timeout=1800)
        sshp = s.sh("sshd -T 2>/dev/null | awk '/^port /{print $2}' | head -1") or "22"
        s.run(f"ufw default deny incoming; ufw default allow outgoing; ufw allow {sshp}/tcp; "
              "ufw allow 80/tcp; ufw allow 443/tcp; ufw allow 443/udp; ufw --force enable", show=False)
        s.put("/etc/fail2ban/jail.d/selfsteal-sshd.local",
              f"[sshd]\nenabled = true\nbackend = systemd\nport = {sshp}\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n")
        s.run("systemctl enable fail2ban && systemctl restart fail2ban", show=False)
        ok(f"{s.label}: ufw (порты {sshp}, 80, 443) и fail2ban настроены")

    def base(self):
        step(4, "Файрвол, fail2ban и пакеты")
        self.base_server(self.relay, "ufw fail2ban python3-systemd curl ca-certificates iproute2 python3")
        self.base_server(self.main, "nginx certbot ufw fail2ban python3-systemd curl ca-certificates "
                                    "python3 wireguard-tools openssl")
        self.main.run("systemctl stop nginx; rm -f /etc/nginx/sites-enabled/default", check=False, show=False)
        self.main.run("timedatectl set-timezone UTC; timedatectl set-ntp true || true", check=False, show=False)
        ok("Сервер 2: часовой пояс UTC, синхронизация времени включена")

    # ── 5. relay ──
    def relay_forward(self):
        step(5, "Проброс 80/443 с сервера 1 на сервер 2")
        r = self.relay.pycall(RELAY_PY, {"main_ip": self.main.ip})
        if not r.get("ok"):
            die("Проброс не настроен: " + str(r.get("error")))
        self.relay.run("sysctl --system >/dev/null; ufw reload", show=False)
        ok(f"Проброс настроен: {self.relay.ip} → {self.main.ip} (80/tcp, 443/tcp, 443/udp)")

    # ── 6. сертификат и Nginx ──
    def cert_nginx(self):
        step(6, "Сертификат Let's Encrypt и Nginx")
        em = f"-m {shlex.quote(self.email)}" if self.email else "--register-unsafely-without-email"
        cmd = (f"certbot certonly --standalone -d {shlex.quote(self.domain)} --agree-tos "
               f"--non-interactive --no-eff-email {em}")
        while True:
            try:
                self.main.run(cmd)
                break
            except CmdError:
                fail("Сертификат не выпущен.")
                say("Проверьте: A-запись ведёт на сервер 1; проброс порта 80 работает; порты 80/443 открыты "
                    "и в панели облачного провайдера; не исчерпан лимит Let's Encrypt.")
                if not confirm("Повторить попытку?", True):
                    die("Остановлено на выпуске сертификата.")
        ok("Сертификат получен")
        self.main.run("mkdir -p /var/www/site /etc/letsencrypt/renewal-hooks/deploy", show=False)
        self.main.put("/var/www/site/index.html", STUB_HTML)
        self.main.put("/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh",
                      "#!/bin/sh\nsystemctl reload nginx\n", 0o755)
        conf = (NGINX_TMPL.replace("@DOMAIN@", self.domain).replace("@NGX@", str(NGINX_PORT))
                .replace("@XPATH@", self.xpath).replace("@WPATH@", self.wpath).replace("@SPATH@", self.spath)
                .replace("@XPORT@", str(XHTTP_PORT)).replace("@WPORT@", str(WARP_PORT))
                .replace("@SPORT@", str(SUB_PORT)))
        self.main.put("/etc/nginx/conf.d/site.conf", conf)
        try:
            self.main.run("nginx -t && systemctl enable --now nginx && systemctl reload nginx", show=False)
        except CmdError as e:
            die("Nginx отклонил конфиг: " + e.out[-400:])
        ok("Nginx настроен: сайт-заглушка и пути XHTTP/WARP/подписки")

    # ── 7. 3x-ui ──
    def panel_api(self, ops, user=None, pw=None):
        return self.main.pycall(PANEL_PY, {
            "base": f"http://127.0.0.1:{self.panel['port']}{self.panel['path']}",
            "user": user or self.panel["user"], "pass": pw or self.panel["pass"], "ops": ops})

    def db_edit(self, args):
        self.main.run("systemctl stop x-ui", show=False)
        try:
            r = self.main.pycall(DB_PY, args)
        finally:
            self.main.run("systemctl start x-ui", check=False, show=False)
        return r

    def install_panel(self):
        step(7, "Установка 3x-ui на сервере 2")
        rules = [
            (r"Choose \[1\]\s*:", "1"),
            (r"customi[sz]e the panel port[^\n]*\[y/n\]\s*:?", "n"),
            (r"Choose an option[^\n]*:", "4"),
            (r"Bind the panel to 127\.0\.0\.1[^\n]*:", "y"),
        ]
        try:
            rc, text = self.main.run_interactive(
                "bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)", rules)
        except CmdError as e:
            die("Установщик 3x-ui не завершился: " + e.out[-400:])
        if self.main.run("test -x /usr/local/x-ui/x-ui", check=False, show=False)[0] != 0:
            die("3x-ui не установился (нет /usr/local/x-ui/x-ui). Смотрите лог.")
        inst = {k: (re.search(p, text) or [None, None])[1] for k, p in (
            ("user", r"Username:\s*(\S+)"), ("pass", r"Password:\s*(\S+)"),
            ("port", r"Port:\s*(\d+)"), ("path", r"WebBasePath:\s*(\S+)"))}
        if inst["pass"]:
            SECRETS.add(inst["pass"])
        user, pw = "adm_" + rand_alnum(6), rand_alnum(20)
        port = secrets.randbelow(25000) + 20000
        path = "/" + rand_alnum(18) + "/"
        SECRETS.add(pw)
        self.main.run(f"/usr/local/x-ui/x-ui setting -username {shlex.quote(user)} -password {shlex.quote(pw)} "
                      f"-port {port} -webBasePath {shlex.quote(path)} </dev/null", check=False, show=False)
        self.main.run("systemctl restart x-ui", show=False)
        time.sleep(4)
        shown = self.main.sh("/usr/local/x-ui/x-ui setting -show </dev/null")
        p2 = re.search(r"(?m)^port:\s*(\d+)", shown)
        w2 = re.search(r"(?m)^webBasePath:\s*(\S+)", shown)
        self.panel = {"user": user, "pass": pw, "port": int(p2.group(1)) if p2 else port,
                      "path": (w2.group(1) if w2 else path)}
        self.panel["path"] = "/" + self.panel["path"].strip("/") + "/"
        r = self.db_edit({"set": {
            "webListen": "127.0.0.1", "subEnable": "true", "subListen": "127.0.0.1",
            "subPort": str(SUB_PORT), "subPath": self.spath, "subDomain": "",
            "subURI": f"https://{self.domain}{self.spath}"}})
        if not r.get("ok"):
            warn("Не удалось записать настройки в базу панели: " + str(r.get("error")))
        wait_for(lambda: self.main.listening("tcp", self.panel["port"]), 40)
        res = self.panel_api([{"op": "list"}])
        if not res.get("ok") and inst["user"] and inst["pass"]:
            warn("Свои логин/пароль не подошли, пробую данные из установщика.")
            res = self.panel_api([{"op": "list"}], inst["user"], inst["pass"])
            if res.get("ok"):
                self.panel.update(user=inst["user"], **{"pass": inst["pass"]})
        if not res.get("ok"):
            die("Не удалось войти в панель по API: " + str(res.get("error")))
        ok("3x-ui установлен, вход по API работает")
        self.save_creds()
        tunnel = f"ssh -L {self.panel['port']}:127.0.0.1:{self.panel['port']} {self.main.user}@{self.main.host}"
        say(f"\n{C['b']}Доступ к панели 3x-ui{C['0']} (панель закрыта от интернета, вход через SSH-туннель):")
        say(f"  1) В НОВОМ окне терминала выполните:  {C['b']}{tunnel}{C['0']}")
        say(f"  2) Откройте в браузере:  {C['b']}http://127.0.0.1:{self.panel['port']}{self.panel['path']}{C['0']}")
        say(f"  Логин:  {C['b']}{self.panel['user']}{C['0']}")
        say(f"  Пароль: {C['b']}{self.panel['pass']}{C['0']}")
        say(f"Эти данные также записаны в файл {self.creds_path}")
        warn("СОХРАНИТЕ логин, пароль и команду туннеля: без них вы не попадёте в панель.")
        input("Нажмите Enter, когда сохранили... ")

    # ── 8. российский трафик через сервер 1 ──
    def country_of(self, ip):
        for url in (f"https://ipinfo.io/{ip}/country", f"https://ipapi.co/{ip}/country/"):
            code = self.main.sh(f"curl -fsS --max-time 8 {url}").strip().upper()
            if re.fullmatch(r"[A-Z]{2}", code):
                return code
        return ""

    def xray_bin(self):
        return self.main.sh("ls /usr/local/x-ui/bin/xray-linux-* 2>/dev/null | head -1")

    def xray_probe(self, outbound, url, port=10891):
        """Поднимает временный Xray на сервере 2 с одним исходящим и делает через него запрос."""
        binp = self.xray_bin()
        if not binp:
            return False, "не найден бинарник xray"
        cfg = {"log": {"loglevel": "warning"},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                             "settings": {"auth": "noauth", "udp": False}}],
               "outbounds": [outbound]}
        base = "/tmp/.ss_probe_" + rand_hex(6)
        self.main.put(base + ".json", json.dumps(cfg), 0o600)
        cmd = (f"{binp} run -c {base}.json >{base}.log 2>&1 & pid=$!; sleep 3; "
               f"curl -sS --max-time 25 --socks5-hostname 127.0.0.1:{port} {url}; rc=$?; "
               f"kill $pid 2>/dev/null; sleep 1; tail -n 3 {base}.log; rm -f {base}.json {base}.log; exit $rc")
        rc, out = self.main.run(cmd, check=False, show=False, log_output=False)
        return rc == 0, out

    def ru_geosites(self):
        out = self.main.sh(
            "cd /usr/local/x-ui/bin 2>/dev/null && for f in geosite.dat geosite_RU.dat; do "
            "[ -f \"$f\" ] || continue; for t in " + " ".join(RU_GEOSITE_CANDIDATES) + "; do "
            "grep -aqi -- \"$t\" \"$f\" && echo \"$f $t\"; done; done")
        res = []
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) == 2:
                entry = f"geosite:{parts[1]}" if parts[0] == "geosite.dat" else f"ext:{parts[0]}:{parts[1]}"
                if entry not in res:
                    res.append(entry)
        return res

    def ru_routing(self):
        self.ru_on = False
        if self.args_ru == "off":
            return
        step(8, "Российский трафик через сервер 1")
        code = self.country_of(self.relay.ip)
        if self.args_ru == "auto" and code and code != "RU":
            ok(f"Сервер 1 находится в стране {code}: российская маршрутизация не нужна")
            return
        if code == "RU":
            say("Сервер 1 определён как российский (RU).")
        else:
            warn("Страну сервера 1 определить не удалось." if not code else f"Сервер 1 в стране {code}.")
        say("Российские сайты, сервисы и банки (в том числе не в зоне .ru) и адреса geoip:ru пойдут в интернет "
            "с IP сервера 1, всё остальное — с сервера 2.")
        if not confirm("Включить такую маршрутизацию?", code == "RU" or self.args_ru == "on"):
            return
        r, m = self.relay, self.main
        try:
            r.run('bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install',
                  timeout=900)
        except CmdError as e:
            warn("Не удалось установить Xray на сервер 1: " + e.out[-300:] + " — маршрутизация РФ отключена.")
            return
        port = secrets.randbelow(30000) + 30000
        while r.listening("tcp", port) or r.listening("udp", port):
            port += 1
        key = base64.b64encode(os.urandom(16)).decode()
        SECRETS.add(key)
        r.run("mkdir -p /usr/local/etc/xray", show=False)
        r.put("/usr/local/etc/xray/config.json", relay_proxy_config(port, key), 0o644)
        if r.run("/usr/local/bin/xray run -test -c /usr/local/etc/xray/config.json",
                 check=False, show=False)[0] != 0:
            warn("Xray на сервере 1 отклонил конфиг — маршрутизация РФ отключена.")
            return
        r.run("systemctl enable xray && systemctl restart xray", show=False)
        r.run(f"ufw allow from {m.ip} to any port {port} proto tcp; "
              f"ufw allow from {m.ip} to any port {port} proto udp; ufw reload", show=False)
        if not wait_for(lambda: r.listening("tcp", port), 20):
            warn("Прокси на сервере 1 не запустился — маршрутизация РФ отключена.")
            return
        if m.run(f"timeout 6 bash -c '</dev/tcp/{r.ip}/{port}'", check=False, show=False)[0] != 0:
            warn(f"Сервер 2 не достучался до {r.ip}:{port}. Проверьте файрвол у провайдера сервера 1.")
            return
        good = None
        for flat in (False, True):
            ob = ru_outbound(r.ip, port, key, flat)
            _, out = self.xray_probe(ob, "https://api.ipify.org")
            if r.ip in out.split():
                good = ob
                break
        if not good:
            warn("Пробный запрос с сервера 2 через сервер 1 не вернул IP сервера 1 — маршрутизация РФ отключена.")
            return
        self.ru_ob, self.ru_port, self.ru_on = good, port, True
        self.ru_geo = self.ru_geosites()
        ok(f"Выход через сервер 1 работает (проверено: внешний IP = {r.ip}). "
           f"Правил: домены {len(RU_DOMAINS)}" + (f", списки {', '.join(self.ru_geo)}" if self.ru_geo else "")
           + ", geoip:ru")

    # ── 9. пользователи ──
    def ask_users(self):
        step(9, "Пользователи")
        n = int(ask("Сколько пользователей создать", "1", lambda v: v.isdigit() and 1 <= int(v) <= 100))
        names = []
        if confirm("Ввести имена вручную? (нет — сгенерировать)", False):
            for i in range(n):
                names.append(ask(f"Имя пользователя {i + 1} (латиница, цифры, - _)",
                                 check=lambda v: re.fullmatch(r"[A-Za-z0-9_-]{2,32}", v) is not None and v not in names,
                                 err="2–32 символа: латиница, цифры, - и _, без повторов."))
        else:
            while len(names) < n:
                names.append("user-" + rand_hex(5))
        for nm in names:
            self.users.append({"id": str(uuid.uuid4()), "auth": rand_alnum(24), "password": rand_alnum(16),
                               "email": nm, "subId": rand_alnum(16), "enable": True, "flow": "",
                               "security": "auto", "limitIp": 0, "totalGB": 0, "expiryTime": 0,
                               "tgId": 0, "comment": "", "reset": 0})

    # ── 9. подключения ──
    def country_flag(self):
        for url in (f"https://ipinfo.io/{self.main.ip}/country", f"https://ipapi.co/{self.main.ip}/country/"):
            code = self.main.sh(f"curl -fsS --max-time 8 {url}").strip().upper()
            if re.fullmatch(r"[A-Z]{2}", code):
                return flag_emoji(code)
        return ""

    def reality_keys(self):
        binp = self.main.sh("ls /usr/local/x-ui/bin/xray-linux-* 2>/dev/null | head -1")
        if not binp:
            die("Не найден бинарник xray в /usr/local/x-ui/bin/")
        priv = pub = None
        for ln in self.main.sh(f"{binp} x25519").splitlines():
            if ":" not in ln:
                continue
            low, val = ln.lower(), ln.split(":", 1)[1].strip()
            if "private" in low:
                priv = val
            elif "public" in low:
                pub = val
        if not priv or not pub:
            die("Не удалось разобрать вывод `xray x25519`.")
        return priv, pub

    def build_inbounds(self, with_warp):
        d, f = self.domain, self.flag
        nm = lambda t: f"{f} {t}" if f else t
        sniff = {"enabled": False}
        sniff_main = ({"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
                      if self.ru_on else sniff)
        ext = [{"forceTls": "tls", "dest": d, "port": 443, "remark": ""}]

        def xhttp(remark, port, path, sn):
            return {"remark": remark, "enable": True, "listen": "127.0.0.1", "port": port, "protocol": "vless",
                    "settings": {"clients": self.users, "decryption": "none", "encryption": "none"},
                    "streamSettings": {"network": "xhttp", "xhttpSettings": {
                        "path": path, "host": d, "mode": "auto", "xPaddingBytes": "100-1000",
                        "scMaxBufferedPosts": 30, "scStreamUpServerSecs": "20-80"},
                        "security": "none", "externalProxy": ext},
                    "sniffing": sn}

        priv, pub = self.reality_keys()
        items = [xhttp(nm("XHTTP"), XHTTP_PORT, self.xpath, sniff_main)]
        if with_warp:
            items.append(xhttp(nm("WARP"), WARP_PORT, self.wpath, sniff))
        items.append({
            "remark": nm("Hysteria2"), "enable": True, "listen": "", "port": 443, "protocol": "hysteria",
            "settings": {"clients": self.users, "version": 2},
            "streamSettings": {
                "network": "hysteria", "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60},
                "security": "tls", "tlsSettings": {
                    "serverName": d, "minVersion": "1.2", "maxVersion": "1.3", "cipherSuites": "",
                    "rejectUnknownSni": False, "disableSystemRoot": False, "enableSessionResumption": False,
                    "certificates": [{"ocspStapling": 0, "oneTimeLoading": False, "usage": "encipherment",
                                      "buildChain": False,
                                      "certificateFile": f"/etc/letsencrypt/live/{d}/fullchain.pem",
                                      "keyFile": f"/etc/letsencrypt/live/{d}/privkey.pem"}],
                    "alpn": ["h3"],
                    "settings": {"echConfigList": "", "pinnedPeerCertSha256": [], "verifyPeerCertByName": ""}},
                "finalmask": {"udp": [{"type": "salamander", "settings": {"password": rand_alnum(24)}}]}},
            "sniffing": sniff_main})
        items.append({
            "remark": nm("Reality"), "enable": True, "listen": "", "port": 443, "protocol": "vless",
            "settings": {"clients": self.users, "decryption": "none", "encryption": "none",
                         "testseed": [900, 500, 900, 256]},
            "streamSettings": {
                "network": "tcp", "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
                "security": "reality", "realitySettings": {
                    "show": False, "xver": 1, "target": f"127.0.0.1:{NGINX_PORT}", "serverNames": [d],
                    "privateKey": priv, "minClientVer": "", "maxClientVer": "", "maxTimediff": 0,
                    "shortIds": [rand_hex(n) for n in (2, 4, 6, 8, 10, 12, 14, 16)], "mldsa65Seed": "",
                    "settings": {"publicKey": pub, "fingerprint": "chrome", "serverName": "",
                                 "spiderX": "/", "mldsa65Verify": ""}}},
            "sniffing": sniff_main})
        return items

    def xray_fix(self):
        self.main.run("systemctl restart x-ui", show=False)
        time.sleep(6)
        if self.main.listening("tcp", 443) or not (self.ru_on and self.ru_geo):
            return
        warn("Xray не стартует с geosite-списками — убираю их: останутся явные домены и geoip:ru.")
        self.db_edit({"template": {"strip_geosite": "ru-relay"}})
        self.ru_geo = []
        time.sleep(6)

    @staticmethod
    def variants(p):
        """Запасные варианты payload: без externalProxy и/или без не-ASCII символов в названии."""
        def copy(x):
            return json.loads(json.dumps(x))

        def noext(x):
            y = copy(x)
            y["streamSettings"].pop("externalProxy", None)
            return y

        def ascii_(x):
            y = copy(x)
            y["remark"] = re.sub(r"[^\x00-\x7f]", "", y["remark"]).strip() or "inbound"
            return y
        v = [p]
        if "externalProxy" in p["streamSettings"]:
            v.append(noext(p))
        if any(ord(c) > 127 for c in p["remark"]):
            v.append(ascii_(p))
            if "externalProxy" in p["streamSettings"]:
                v.append(ascii_(noext(p)))
        return v

    def inbounds(self):
        step(10, "Подключения (Reality, XHTTP, WARP, Hysteria2)")
        self.flag = self.country_flag()
        ok(f"Флаг в названиях: {self.flag or 'не определён — только название типа'}")
        w = self.main.pycall(WARP_PY, {})
        if w.get("ok"):
            _, out = self.xray_probe(w["outbound"], "https://www.cloudflare.com/cdn-cgi/trace")
            if re.search(r"warp=(on|plus)", out):
                self.warp_ob = w["outbound"]
                ok("WARP: аккаунт зарегистрирован, трафик через Cloudflare WARP проходит")
            else:
                warn("WARP зарегистрирован, но проверочный запрос через него не прошёл — профиль WARP пропущен.")
        else:
            warn(f"WARP не настроен ({w.get('error')}). Профиль WARP будет пропущен.")
        existing = (self.panel_api([{"op": "list"}])["results"][0].get("obj")) or []
        conflict = [i for i in existing if i.get("port") in (443, XHTTP_PORT, WARP_PORT)]
        if conflict:
            names = ", ".join(i.get("remark", "?") for i in conflict)
            if self.resume and confirm(f"В панели есть инбаунды от прошлой попытки ({names}). Удалить и создать заново?", True):
                self.panel_api([{"op": "del", "id": i["id"]} for i in conflict])
            else:
                die("В панели уже есть инбаунды на портах 443/2024/2025. Нужна чистая панель.")
        items = self.build_inbounds(self.warp_ob is not None)
        vs = [self.variants(p) for p in items]
        res = self.panel_api([{"op": "add", "payloads": v} for v in vs])
        if not res.get("ok"):
            die("Панель не приняла запрос: " + str(res.get("error")))
        for p, v, r in zip(items, vs, res["results"]):
            if r.get("success"):
                used = r.get("used", 0)
                ok(f"Создан: {v[used]['remark']}")
                if used:
                    why = []
                    if "externalProxy" in p["streamSettings"] and "externalProxy" not in v[used]["streamSettings"]:
                        why.append("без externalProxy: внешний адрес для ссылок задайте в разделе «Хосты»")
                    if v[used]["remark"] != p["remark"]:
                        why.append("название без флага/эмодзи")
                    warn("Использован запасной вариант: " + "; ".join(why))
            else:
                log("  ошибка создания: " + json.dumps(r, ensure_ascii=False))
                die(f"Не удалось создать «{p['remark']}»: {r.get('msg')}\n  Диагностика: "
                    f"{r.get('diag', '—')}\n  Панель сервера 2: journalctl -u x-ui --no-pager -n 40 | grep -iE 'csrf|403|forbidden'\n"
                    "  Продолжить с этого места можно командой: python3 selfsteal_deploy.py --resume")
        tpl = {"outbounds": [], "front": [], "back": []}
        lst = self.panel_api([{"op": "list"}])["results"][0].get("obj") or []
        warp_id = None
        if self.warp_ob:
            warp = next((i for i in lst if i["port"] == WARP_PORT), None)
            warp_id = warp["id"] if warp else None
            tag = warp["tag"] if warp else f"in-{WARP_PORT}-tcp"
            tpl["outbounds"].append(self.warp_ob)
            tpl["front"].append({"type": "field", "inboundTag": [tag], "outboundTag": "warp"})
        if self.ru_on:
            tpl["outbounds"].append(self.ru_ob)
            tpl["back"] = ru_rules(self.ru_geo)
            tpl["domain_strategy"] = "IPIfNonMatch"
        if tpl["outbounds"]:
            r = self.db_edit({"template": tpl})
            if r.get("ok"):
                ok("Шаблон Xray обновлён: " + ", ".join(o["tag"] for o in tpl["outbounds"]))
            else:
                warn("Не удалось записать маршрутизацию в шаблон Xray: " + str(r.get("error")))
                if self.warp_ob and warp_id:
                    self.panel_api([{"op": "del", "id": warp_id}])
                    warn("Профиль WARP удалён, чтобы он не работал в обход WARP.")
                self.warp_ob = None
                self.ru_on = False
        if not wait_for(lambda: self.main.listening("tcp", 443), 40):
            self.xray_fix()

    # ── 10. проверки ──
    def chk(self, name, fn, fix=None):
        try:
            good, detail = fn()
        except Exception as e:
            good, detail = False, str(e)
        if not good and fix:
            try:
                fix()
                time.sleep(4)
                good, detail = fn()
            except Exception as e:
                detail = str(e)
        (ok if good else fail)(f"{name}" + (f" — {detail}" if detail else ""))
        self.checks.append((good, name, detail))

    def sub_url(self, u):
        return f"https://{self.domain}{self.spath}{u['subId']}"

    def verify(self):
        step(11, "Проверка работоспособности")
        m, r = self.main, self.relay
        pp = self.panel["port"]
        restart = lambda: m.run("systemctl restart x-ui", show=False)
        self.chk("3x-ui запущен", lambda: (m.sh("systemctl is-active x-ui") == "active", ""), restart)
        need_tcp = [XHTTP_PORT, 443, SUB_PORT, NGINX_PORT] + ([WARP_PORT] if self.warp_ob else [])
        self.chk("Xray слушает нужные TCP-порты",
                 lambda: (all(m.listening("tcp", p) for p in need_tcp), ""), self.xray_fix)
        self.chk("Hysteria2 слушает UDP 443", lambda: (bool(m.listening("udp", 443)), ""), restart)
        self.chk("Панель доступна только локально",
                 lambda: (set(m.listening("tcp", pp)) <= {"127.0.0.1"} and bool(m.listening("tcp", pp)), ""),
                 lambda: (self.db_edit({"set": {"webListen": "127.0.0.1"}}), None))
        self.chk("Nginx работает", lambda: (m.sh("nginx -t >/dev/null 2>&1 && systemctl is-active nginx") == "active", ""),
                 lambda: m.run("systemctl restart nginx", show=False))
        for s in (r, m):
            self.chk(f"{s.label}: ufw активен", lambda s=s: ("Status: active" in s.sh("ufw status | head -1"), ""),
                     lambda s=s: s.run("ufw --force enable", show=False))
            self.chk(f"{s.label}: fail2ban (sshd)", lambda s=s: (
                s.run("fail2ban-client status sshd", check=False, show=False, log_output=False)[0] == 0, ""),
                     lambda s=s: s.run("systemctl restart fail2ban", show=False))
        self.chk("Сервер 1: проброс портов активен", lambda: (
            r.sh("iptables -t nat -S | grep -c DNAT").strip() == "3"
            and r.sh("sysctl -n net.ipv4.ip_forward") == "1", ""),
                 lambda: r.run("sysctl --system >/dev/null; ufw reload", show=False))

        def https():
            end = time.time() + 40
            code = "000"
            while time.time() < end:
                code = http_code(f"https://{self.domain}/")
                if code == "200":
                    break
                time.sleep(5)
            return code == "200", f"HTTP {code} (цепочка клиент → сервер 1 → Xray → Nginx, валидный сертификат)"
        self.chk(f"https://{self.domain} отвечает", https)

        def path_code(p):
            c = http_code(f"https://{self.domain}{p}/")
            return c == "400", f"HTTP {c} (ожидается 400 — запрос дошёл до Xray)"
        self.chk("Путь XHTTP доходит до Xray", lambda: path_code(self.xpath))
        if self.warp_ob:
            self.chk("Путь WARP доходит до Xray", lambda: path_code(self.wpath))
            self.chk("WARP в конфиге Xray", lambda: (
                '"tag": "warp"' in m.sh("cat /usr/local/x-ui/bin/config.json") and m.listening("tcp", WARP_PORT) != [],
                "реальный выход через WARP проверьте с телефона: IP должен быть Cloudflare"))
        self.chk("Продление сертификата (dry-run)", lambda: (
            m.run("certbot renew --dry-run", check=False, show=False, log_output=False)[0] == 0, ""))
        self.chk("Сервер 2: часовой пояс UTC",
                 lambda: (m.sh("timedatectl show -p Timezone --value") in ("UTC", "Etc/UTC"), ""),
                 lambda: m.run("timedatectl set-timezone UTC", show=False))
        if self.ru_on:
            self.chk("Сервер 1: прокси для российского трафика запущен",
                     lambda: (r.sh("systemctl is-active xray") == "active" and bool(r.listening("tcp", self.ru_port)), ""),
                     lambda: r.run("systemctl restart xray", show=False))
            self.chk("Сервер 2: правила маршрутизации РФ в конфиге Xray",
                     lambda: ('"ru-relay"' in m.sh("cat /usr/local/x-ui/bin/config.json"), ""), restart)

            def ru_exit():
                _, out = self.xray_probe(self.ru_ob, "https://api.ipify.org")
                return r.ip in out.split(), f"внешний IP при выходе через сервер 1: {out.split()[0] if out.split() else '—'}"
            self.chk("Российский трафик выходит с IP сервера 1", ru_exit)
        self.verify_sub()

    def verify_sub(self):
        u = self.users[0]
        out = ""
        for _ in range(6):
            r = subprocess.run(["curl", "-sS", "--max-time", "25", self.sub_url(u)], capture_output=True, text=True)
            out = r.stdout
            if out.strip() and "<html" not in out.lower():
                break
            time.sleep(5)
        links = [x for x in b64_text(out).splitlines() if "://" in x]
        if not links:
            fail("Подписка не отдаёт ссылки. Проверьте раздел «Настройки панели → Подписка» "
                 f"(включить, порт {SUB_PORT}, путь {self.spath}).")
            self.checks.append((False, "Подписка", ""))
            return
        summary, problems = analyze_links(links, self.domain)
        ok(f"Подписка работает, ссылок: {len(links)}")
        for s in summary:
            say(f"    {C['d']}{s}{C['0']}")
        self.checks.append((True, "Подписка", f"{len(links)} ссылок"))
        if problems:
            warn("Для " + ", ".join(problems) + " в подписке не домен:443 с TLS. Откройте панель → «Хосты» и "
                 f"создайте хост для каждого из этих инбаундов: адрес {self.domain}, порт 443, безопасность TLS, "
                 f"SNI {self.domain}, fingerprint chrome, ALPN h2.")

    # ── 11. сайт ──
    def site(self):
        step(12, "Сайт на домене")
        if not confirm("Заменить сайт-заглушку своим сайтом?", False):
            ok("Остаётся стандартная заглушка")
            return
        say("Пришлите код страницы сюда: вставьте HTML целиком, нажмите Enter и подождите пару секунд.")
        html = read_paste()
        if len(html.strip()) < 20:
            warn("Код не получен, заглушка осталась.")
            return
        self.main.put("/var/www/site/index.html", html)
        ok(f"Сайт обновлён ({len(html)} символов)")
        code = http_code(f"https://{self.domain}/")
        (ok if code == "200" else warn)(f"https://{self.domain}/ → HTTP {code}")

    # ── 12. смена паролей ──
    def rotate(self):
        step(13, "Смена паролей серверов")
        for s in (self.relay, self.main):
            pw = rand_alnum(24)
            SECRETS.add(pw)
            s.run(f"echo {shlex.quote(s.user + ':' + pw)} | chpasswd", show=False)
            self.new_pw[s.label] = (s.user, s.host, pw)
        self.save_creds()
        say(f"\n{C['b']}Новые пароли серверов:{C['0']}")
        for label, (u, h, pw) in self.new_pw.items():
            say(f"  {label}:  {u}@{h}   пароль: {C['b']}{pw}{C['0']}")
        warn("СОХРАНИТЕ новые пароли. Старые больше не действуют.")
        input("Нажмите Enter, когда сохранили... ")

    # ── итог и файл с доступами ──
    def save_creds(self):
        L = [f"Домен: {self.domain}", f"Сервер 1 (входной): {self.relay.user}@{self.relay.host}",
             f"Сервер 2 (основной): {self.main.user}@{self.main.host}", ""]
        if self.panel:
            L += ["Панель 3x-ui (только через SSH-туннель):",
                  f"  туннель: ssh -L {self.panel['port']}:127.0.0.1:{self.panel['port']} {self.main.user}@{self.main.host}",
                  f"  адрес: http://127.0.0.1:{self.panel['port']}{self.panel['path']}",
                  f"  логин: {self.panel['user']}", f"  пароль: {self.panel['pass']}", ""]
        for u in self.users:
            L.append(f"Пользователь {u['email']}: {self.sub_url(u)}")
        if self.new_pw:
            L += ["", "Новые пароли серверов:"]
            L += [f"  {k}: {v[0]}@{v[1]} / {v[2]}" for k, v in self.new_pw.items()]
        fd = os.open(self.creds_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(L) + "\n")

    def summary(self):
        step(14, "Итог")
        bad = [c for c in self.checks if not c[0]]
        (ok if not bad else warn)(f"Проверок пройдено: {len(self.checks) - len(bad)} из {len(self.checks)}")
        for _, name, detail in bad:
            fail(f"{name} {detail}")
        say(f"\n{C['b']}Подписки пользователей{C['0']} (добавьте ссылку в Happ или INCY, формат «подписка по ссылке»):")
        for u in self.users:
            say(f"  {u['email']}:  {self.sub_url(u)}")
        say(f"Часовой пояс сервера 2: UTC")
        if self.ru_on:
            say(f"Российский трафик (сервисы, банки, geoip:ru) выходит с IP сервера 1 ({self.relay.ip}), "
                "остальной — с сервера 2.")
        if self.reboot_local:
            warn("Нужно перезагрузить сервер, на котором запущен скрипт: выполните reboot.")
        say(f"\nВсе данные доступа: {self.creds_path} (права 600, перенесите в менеджер паролей)")
        say(f"Лог установки: {LOG_PATH}")

    def tail(self):
        self.ask_users()
        self.inbounds()
        self.save_creds()
        self.verify()
        self.site()
        self.rotate()
        self.summary()

    def go(self):
        if self.resume:
            self.intro_resume()
            self.connect()
            self.tail()
            return
        self.intro()
        self.dns()
        self.connect()
        self.update()
        self.base()
        self.relay_forward()
        self.cert_nginx()
        self.install_panel()
        self.save_state()
        self.ru_routing()
        self.save_state()
        self.tail()


def main():
    ap = argparse.ArgumentParser(description="Развёртывание Self-Steal на двух серверах")
    ap.add_argument("--force", action="store_true", help="не проверять, что сервер 2 чистый")
    ap.add_argument("--ru-routing", choices=("auto", "on", "off"), default="auto",
                    help="российский трафик через сервер 1: auto — только если сервер 1 в РФ")
    ap.add_argument("--resume", action="store_true",
                    help="продолжить после сбоя с шага «Пользователи» (панель уже установлена)")
    args = ap.parse_args()
    d = Deploy(force=args.force, ru=args.ru_routing, resume=args.resume)
    try:
        d.go()
    except CmdError as e:
        fail(f"Команда завершилась с ошибкой: {e}")
        for ln in e.out.splitlines()[-12:]:
            say(f"    {ln}")
        die("Остановлено. Исправьте причину и запустите скрипт снова (для повторного запуска сервер 2 "
            "должен быть чистым либо используйте --force).")
    except KeyboardInterrupt:
        say("\nПрервано пользователем.")
        sys.exit(130)


if __name__ == "__main__":
    main()
