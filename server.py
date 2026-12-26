#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
J.A.R.V.I.S. Shield — Hardened static web server for the J.A.R.V.I.S. Website.
Zero external dependencies (Python 3.9+ stdlib only).
Features:
  - Strict public file allowlist (impossible to read .py, .env, Dockerfile, hidden files)
  - Path traversal / null-byte / scanner probe blocking
  - Per-IP sliding-window rate limiter + automatic temporary ban + bounded memory
  - GET / HEAD method whitelist (405 on POST/PUT/DELETE/TRACE/OPTIONS)
  - Enterprise HTTP security headers (CSP, HSTS, X-Frame-Options, COOP, CORP, Permissions-Policy)
  - Chunked streaming + HTTP Range support for installer downloads
"""
import collections
import hashlib
import json
import mimetypes
import os
import posixpath
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(ROOT, ".data")
BUG_REPORTS_FILE = os.path.join(DATA_DIR, "bug_reports.jsonl")
BUG_WRITE_LOCK = threading.Lock()
BUG_RATE_LOCK = threading.Lock()
BUG_IP_HITS: dict[str, collections.deque] = {}
BUG_RATE_WINDOW = 600.0   # 10 минут
BUG_RATE_MAX = 3          # максимум 3 отчёта с одного IP за 10 минут
BUG_MAX_BYTES = 4096
HOST = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", "8090"))
TRUST_PROXY = bool(os.environ.get("PORT") or os.environ.get("TRUST_PROXY"))

# Explicit allowlist of downloadable/public paths (relative to ROOT, POSIX style)
ALLOWED_EXACT = {
    "index.html",
    "style.css",
    "app.js",
    "robots.txt",
    "sitemap.xml",
}
ALLOWED_PREFIXES = (
    "assets/",
    "downloads/",
)
ALLOWED_EXTS = {
    ".html", ".css", ".js", ".txt", ".xml", ".ico", ".png", ".jpg", ".jpeg",
    ".webp", ".svg", ".mp3", ".exe", ".gz", ".zip", ".json", ".apk",
}
SCANNER_TRAPS = (
    "/wp-admin", "/wp-login", "/wp-content", "/xmlrpc.php", "/.env",
    "/.git", "/phpmyadmin", "/pma", "/admin", "/cgi-bin", "/shell",
    "/server-status", "/actuator", "/config.php", "/backup",
)

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "media-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "upgrade-insecure-requests"
)

# Bounded per-IP rate limiter + auto-ban
RATE_LOCK = threading.Lock()
RATE_WINDOW = 10.0
RATE_MAX_REQ = 120      # normal page + assets + cloud relay telemetry fit comfortably under 120/10s
BAN_DURATION = 120.0    # 2 min ban for aggressive flood/scanner bots
MAX_TRACKED_IPS = 10000
IP_HITS: dict[str, collections.deque] = {}
IP_BANS: dict[str, float] = {}

# ---------- J.A.R.V.I.S. Worldwide Cloud Relay + Wake-on-LAN Hub ----------
RELAY_STATE_FILE = os.path.join(DATA_DIR, "relay_rooms.json")
RELAY_SAVE_LOCK = threading.Lock()
_RELAY_LAST_SAVE = 0.0
RELAY_LOCK = threading.Lock()
RELAY_ROOMS: dict[str, dict] = {}
RELAY_MAX_ROOMS = 2500
RELAY_HOST_MAX_BYTES = 524288    # 512 KB for host app list + telemetry snapshot
RELAY_CLIENT_MAX_BYTES = 65536   # 64 KB for mobile commands
RELAY_BAD_LOCK = threading.Lock()
RELAY_BAD_HITS: dict[str, collections.deque] = {}
RELAY_BAD_WINDOW = 300.0
RELAY_BAD_MAX = 12               # max 12 wrong pair-code guesses per 5 min per IP
MAC_RE = re.compile(r"^[0-9A-Fa-f]{12}$")
WOL_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$|^(?:\d{1,3}\.){3}\d{1,3}$")


def _clean_wol_host(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or len(s) > 120:
        return ""
    if s in ("127.0.0.1", "0.0.0.0", "localhost") or s.startswith(("10.", "192.168.", "100.64.")):
        return ""
    return s if WOL_HOST_RE.match(s) else ""


def _make_room(code: str, sec_hash: str, pub_ip: str = "") -> dict:
    cond_lock = threading.Lock()
    return {
        "code": code,
        "display_code": _fmt_pair_code(code),
        "secret_hash": sec_hash,
        "last_seen": 0.0,
        "last_bridge_seen": 0.0,
        "public_ip": pub_ip,
        "mac_addr": "",
        "wol_port": 9,
        "wol_host": "",
        "wol_diag": {},
        "info": {},
        "telemetry": {},
        "apps": [],
        "custom": [],
        "work_apps": [],
        "music": [],
        "lock": cond_lock,
        "cmd_cond": threading.Condition(cond_lock),
        "res_cond": threading.Condition(cond_lock),
        "bridge_cond": threading.Condition(cond_lock),
        "cmd_queue": collections.deque(maxlen=64),
        "wol_jobs": collections.deque(maxlen=16),
        "results": {},
    }


def _load_relay_rooms():
    if not os.path.isfile(RELAY_STATE_FILE):
        return
    try:
        with open(RELAY_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return
        loaded = 0
        with RELAY_LOCK:
            for code, meta in data.items():
                if not isinstance(meta, dict) or len(RELAY_ROOMS) >= RELAY_MAX_ROOMS:
                    continue
                nc = _norm_pair_code(code)
                sh = str(meta.get("secret_hash") or "")
                if not nc or len(sh) != 64:
                    continue
                r = _make_room(nc, sh, str(meta.get("public_ip") or ""))
                r["mac_addr"] = str(meta.get("mac_addr") or "")
                try:
                    wp = int(meta.get("wol_port") or 9)
                    if 1 <= wp <= 65535:
                        r["wol_port"] = wp
                except Exception:
                    pass
                r["wol_host"] = _clean_wol_host(meta.get("wol_host") or "")
                if isinstance(meta.get("wol_diag"), dict):
                    r["wol_diag"] = meta["wol_diag"]
                if isinstance(meta.get("info"), dict):
                    r["info"] = meta["info"]
                RELAY_ROOMS[nc] = r
                loaded += 1
        print(f"Loaded {loaded} persisted relay room(s).", flush=True)
    except Exception as e:
        print("Relay state load skipped:", type(e).__name__, e, flush=True)


def _save_relay_rooms(force: bool = False):
    global _RELAY_LAST_SAVE
    now = time.monotonic()
    if not force and (now - _RELAY_LAST_SAVE) < 12.0:
        return
    if not RELAY_SAVE_LOCK.acquire(blocking=False):
        return
    try:
        _RELAY_LAST_SAVE = now
        os.makedirs(DATA_DIR, exist_ok=True)
        snap = {}
        with RELAY_LOCK:
            for code, room in RELAY_ROOMS.items():
                with room["lock"]:
                    snap[code] = {
                        "secret_hash": room.get("secret_hash") or "",
                        "public_ip": room.get("public_ip") or "",
                        "mac_addr": room.get("mac_addr") or "",
                        "wol_port": int(room.get("wol_port") or 9),
                        "wol_host": room.get("wol_host") or "",
                        "wol_diag": room.get("wol_diag") if isinstance(room.get("wol_diag"), dict) else {},
                        "info": room.get("info") if isinstance(room.get("info"), dict) else {},
                    }
        tmp = RELAY_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False)
        os.replace(tmp, RELAY_STATE_FILE)
    except Exception:
        pass
    finally:
        RELAY_SAVE_LOCK.release()


def _norm_pair_code(raw: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]", "", str(raw or "")).upper()
    return s if 8 <= len(s) <= 24 else ""


def _fmt_pair_code(norm_code: str) -> str:
    if len(norm_code) == 12:
        return f"{norm_code[:4]}-{norm_code[4:8]}-{norm_code[8:]}"
    return norm_code


def _relay_bad_allowed(ip: str) -> bool:
    now = time.monotonic()
    with RELAY_BAD_LOCK:
        if len(RELAY_BAD_HITS) > MAX_TRACKED_IPS:
            for old_ip in list(RELAY_BAD_HITS.keys())[: MAX_TRACKED_IPS // 4]:
                RELAY_BAD_HITS.pop(old_ip, None)
        dq = RELAY_BAD_HITS.get(ip)
        if not dq:
            return True
        while dq and dq[0] < now - RELAY_BAD_WINDOW:
            dq.popleft()
        return len(dq) < RELAY_BAD_MAX


def _relay_record_bad(ip: str):
    now = time.monotonic()
    with RELAY_BAD_LOCK:
        dq = RELAY_BAD_HITS.setdefault(ip, collections.deque())
        while dq and dq[0] < now - RELAY_BAD_WINDOW:
            dq.popleft()
        dq.append(now)


def _send_wol_udp(target_ip: str, mac_raw: str, custom_port: int = 9) -> bool:
    clean_mac = re.sub(r"[^0-9A-Fa-f]", "", str(mac_raw or ""))
    if not MAC_RE.match(clean_mac) or not target_ip or target_ip in ("127.0.0.1", "::1", "localhost"):
        return False
    try:
        mac_bytes = bytes.fromhex(clean_mac)
        packet = (b"\xff" * 6) + (mac_bytes * 16)
        ports = {9, 7}
        if isinstance(custom_port, int) and 1 <= custom_port <= 65535:
            ports.add(custom_port)
        sent = False
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1.0)
        try:
            for p in ports:
                try:
                    sock.sendto(packet, (target_ip, p))
                    sent = True
                except OSError:
                    pass
        finally:
            sock.close()
        return sent
    except Exception:
        return False


def _evict_stale_rooms(now_mono: float):
    if len(RELAY_ROOMS) < RELAY_MAX_ROOMS:
        return
    # Remove rooms inactive > 24h first, otherwise oldest 15%
    stale = [k for k, r in RELAY_ROOMS.items() if now_mono - r.get("last_seen", 0.0) > 86400.0]
    for k in stale:
        RELAY_ROOMS.pop(k, None)
    if len(RELAY_ROOMS) >= RELAY_MAX_ROOMS:
        by_age = sorted(RELAY_ROOMS.items(), key=lambda kv: kv[1].get("last_seen", 0.0))
        for k, _ in by_age[: max(1, RELAY_MAX_ROOMS // 7)]:
            RELAY_ROOMS.pop(k, None)


def check_rate(ip: str, cost: int = 1) -> tuple[bool, int]:
    now = time.monotonic()
    with RATE_LOCK:
        ban_until = IP_BANS.get(ip, 0.0)
        if ban_until > now:
            return False, int(ban_until - now) + 1
        elif ban_until:
            IP_BANS.pop(ip, None)

        if len(IP_HITS) > MAX_TRACKED_IPS:
            # Evict oldest quarter to prevent OOM under distributed flood
            for old_ip in list(IP_HITS.keys())[: MAX_TRACKED_IPS // 4]:
                IP_HITS.pop(old_ip, None)

        dq = IP_HITS.get(ip)
        if dq is None:
            dq = collections.deque()
            IP_HITS[ip] = dq
        cutoff = now - RATE_WINDOW
        while dq and dq[0] < cutoff:
            dq.popleft()
        for _ in range(cost):
            dq.append(now)
        if len(dq) > RATE_MAX_REQ:
            IP_BANS[ip] = now + BAN_DURATION
            IP_HITS.pop(ip, None)
            return False, int(BAN_DURATION)
        return True, 0


def resolve_public_file(raw_path: str):
    if "\x00" in raw_path or "\\" in raw_path:
        return None, "bad_chars"
    parsed = urllib.parse.urlsplit(raw_path)
    decoded = urllib.parse.unquote(parsed.path)
    if "\x00" in decoded or "\\" in decoded or ".." in decoded:
        return None, "traversal"

    low = decoded.lower()
    for trap in SCANNER_TRAPS:
        if low.startswith(trap):
            return None, "trap"

    norm = posixpath.normpath(decoded).lstrip("/")
    if norm in ("", "."):
        norm = "index.html"

    # Reject dotfiles or hidden segments anywhere in path
    parts = norm.split("/")
    if any(not p or p.startswith(".") or p in ("..",) for p in parts):
        return None, "hidden"

    allowed = (norm in ALLOWED_EXACT) or any(norm.startswith(pref) for pref in ALLOWED_PREFIXES)
    if not allowed:
        return None, "not_allowed"

    ext = os.path.splitext(norm)[1].lower()
    if ext not in ALLOWED_EXTS:
        return None, "bad_ext"

    abs_path = os.path.realpath(os.path.join(ROOT, *parts))
    root_real = os.path.realpath(ROOT)
    if not (abs_path == root_real or abs_path.startswith(root_real + os.sep)):
        return None, "escape"
    if not os.path.isfile(abs_path):
        return None, "not_found"
    return abs_path, norm


class HardenedHandler(BaseHTTPRequestHandler):
    server_version = "JARVIS-Shield"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "JARVIS-Shield"

    def log_message(self, fmt, *args):
        # Minimal sanitized logging (no user-controlled newlines)
        msg = (fmt % args).replace("\r", "").replace("\n", "")
        sys.stdout.write(f"[{self._client_ip()}] {msg}\n")
        sys.stdout.flush()

    def _client_ip(self) -> str:
        if TRUST_PROXY:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()[:64]
            xri = self.headers.get("X-Real-IP", "")
            if xri:
                return xri.strip()[:64]
        return self.client_address[0]

    def _send_security_headers(self, rel_path: str = ""):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
        self.send_header("Content-Security-Policy", CSP_HEADER)
        if rel_path.startswith("downloads/"):
            fn = os.path.basename(rel_path)
            self.send_header("Content-Disposition", f'attachment; filename="{fn}"')
            self.send_header("Cache-Control", "public, max-age=3600")
        elif rel_path.endswith(".html"):
            self.send_header("Cache-Control", "no-cache, must-revalidate")
        else:
            self.send_header("Cache-Control", "public, max-age=86400")

    def _send_error_plain(self, code: int, body: bytes, extra_headers=None):
        self.send_response(code)
        self._send_security_headers()
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, code: int, obj: dict, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _reject_method(self):
        self._send_error_plain(405, b"Method Not Allowed", {"Allow": "GET, HEAD"})

    def _send_relay_json(self, code: int, obj: dict):
        self._send_json(code, obj, {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Pair-Code",
            "Cache-Control": "no-store",
        })

    def do_OPTIONS(self):
        clean_p = self.path.split("?", 1)[0]
        if clean_p.startswith("/api/relay/"):
            self.send_response(204)
            self._send_security_headers()
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Pair-Code")
            self.send_header("Access-Control-Max-Age", "86400")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._reject_method()

    def _handle_relay_post(self, route: str, ip: str):
        ct = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in ct:
            self._send_relay_json(415, {"ok": False, "error": "content_type"})
            return
        max_len = RELAY_HOST_MAX_BYTES if route == "/api/relay/host_poll" else RELAY_CLIENT_MAX_BYTES
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_relay_json(400, {"ok": False, "error": "bad_length"})
            return
        if length <= 0 or length > max_len:
            self._send_relay_json(413, {"ok": False, "error": "too_large"})
            return
        try:
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("not_dict")
        except Exception:
            self._send_relay_json(400, {"ok": False, "error": "bad_json"})
            return

        code = _norm_pair_code(payload.get("pair_code") or "")
        if not code:
            self._send_relay_json(400, {"ok": False, "error": "bad_code", "message": "Неверный код доступа ПК."})
            return

        now_mono = time.monotonic()

        if route == "/api/relay/host_poll":
            secret_raw = str(payload.get("host_secret") or "").strip()
            if len(secret_raw) < 16 or len(secret_raw) > 128:
                self._send_relay_json(400, {"ok": False, "error": "bad_secret"})
                return
            sec_hash = hashlib.sha256(secret_raw.encode("utf-8")).hexdigest()
            with RELAY_LOCK:
                _evict_stale_rooms(now_mono)
                room = RELAY_ROOMS.get(code)
                if room is not None and not secrets.compare_digest(room["secret_hash"], sec_hash):
                    if room.get("last_seen", 0.0) > 0 and (now_mono - room.get("last_seen", 0.0)) < 86400.0:
                        self._send_relay_json(403, {"ok": False, "error": "code_in_use"})
                        return
                    room = None
                if room is None:
                    room = _make_room(code, sec_hash, ip)
                    RELAY_ROOMS[code] = room

            meta_changed = False
            with room["lock"]:
                room["last_seen"] = time.monotonic()
                if ip and ip not in ("127.0.0.1", "::1") and room.get("public_ip") != ip:
                    room["public_ip"] = ip
                    meta_changed = True
                mac_in = re.sub(r"[^0-9A-Fa-f]", "", str(payload.get("mac_addr") or "")).upper()
                if MAC_RE.match(mac_in):
                    fmt_mac = ":".join(mac_in[i:i + 2] for i in range(0, 12, 2))
                    if room.get("mac_addr") != fmt_mac:
                        room["mac_addr"] = fmt_mac
                        meta_changed = True
                try:
                    wp = int(payload.get("wol_port") or 9)
                    if 1 <= wp <= 65535 and room.get("wol_port") != wp:
                        room["wol_port"] = wp
                        meta_changed = True
                except Exception:
                    pass
                if "wol_host" in payload:
                    wh = _clean_wol_host(payload.get("wol_host") or "")
                    if room.get("wol_host") != wh:
                        room["wol_host"] = wh
                        meta_changed = True
                if isinstance(payload.get("wol_diag"), dict):
                    wd_clean = {
                        "local_ip": str(payload["wol_diag"].get("local_ip") or "")[:32],
                        "broadcast": str(payload["wol_diag"].get("broadcast") or "")[:32],
                        "cgnat": bool(payload["wol_diag"].get("cgnat", False)),
                        "double_nat": bool(payload["wol_diag"].get("double_nat", False)),
                        "hops": [str(h)[:32] for h in (payload["wol_diag"].get("hops") or [])[:6]],
                    }
                    if room.get("wol_diag") != wd_clean:
                        room["wol_diag"] = wd_clean
                        meta_changed = True
                if isinstance(payload.get("info"), dict):
                    room["info"] = payload["info"]
                if isinstance(payload.get("telemetry"), dict):
                    room["telemetry"] = payload["telemetry"]
                if isinstance(payload.get("apps"), list):
                    room["apps"] = payload["apps"][:400]
                if isinstance(payload.get("custom"), list):
                    room["custom"] = payload["custom"][:60]
                if isinstance(payload.get("work_apps"), list):
                    room["work_apps"] = payload["work_apps"][:20]
                if isinstance(payload.get("music"), list):
                    room["music"] = payload["music"][:120]

                res_in = payload.get("results")
                if isinstance(res_in, dict) and res_in:
                    now_r = time.monotonic()
                    # Prune expired results older than 30s
                    expired = [rk for rk, rv in room["results"].items() if now_r - rv.get("ts", 0.0) > 30.0]
                    for rk in expired:
                        room["results"].pop(rk, None)
                    for req_id, r_obj in list(res_in.items())[:32]:
                        if isinstance(r_obj, dict):
                            room["results"][str(req_id)] = {
                                "ts": now_r,
                                "code": int(r_obj.get("code") or 200),
                                "data": r_obj.get("data") if isinstance(r_obj.get("data"), dict) else {"ok": False},
                            }
                    room["res_cond"].notify_all()

                wait_sec = 0.0
                try:
                    wait_sec = min(20.0, max(0.0, float(payload.get("wait_sec") or 0.0)))
                except Exception:
                    wait_sec = 0.0

            _save_relay_rooms(force=meta_changed)

            with room["lock"]:
                if not room["cmd_queue"] and wait_sec > 0.0:
                    room["cmd_cond"].wait(timeout=wait_sec)

                room["last_seen"] = time.monotonic()
                bridge_online = room.get("last_bridge_seen", 0.0) > 0 and (room["last_seen"] - room.get("last_bridge_seen", 0.0)) < 45.0
                cmds = []
                while room["cmd_queue"] and len(cmds) < 12:
                    cmds.append(room["cmd_queue"].popleft())

            self._send_relay_json(200, {"ok": True, "commands": cmds, "wol_bridge_online": bridge_online})
            return

        # Client routes: protect against brute-forcing pair codes
        if not _relay_bad_allowed(ip):
            self._send_relay_json(429, {"ok": False, "error": "too_many_attempts", "message": "Слишком много неверных попыток ввода кода. Подождите 5 минут."})
            return

        with RELAY_LOCK:
            room = RELAY_ROOMS.get(code)

        if route == "/api/relay/wol_bridge_poll":
            if room is None:
                _relay_record_bad(ip)
                self._send_relay_json(404, {"ok": False, "error": "not_found", "message": "Код ПК не найден в облаке. Откройте Джарвис на ПК один раз."})
                return
            wait_b = 0.0
            try:
                wait_b = min(20.0, max(0.0, float(payload.get("wait_sec") or 0.0)))
            except Exception:
                wait_b = 0.0
            with room["lock"]:
                room["last_bridge_seen"] = time.monotonic()
                if not room["wol_jobs"] and wait_b > 0.0:
                    room["bridge_cond"].wait(timeout=wait_b)
                now_b = time.monotonic()
                room["last_bridge_seen"] = now_b
                jobs = []
                while room["wol_jobs"] and len(jobs) < 8:
                    jobs.append(room["wol_jobs"].popleft())
                mac_b = room.get("mac_addr") or ""
                wd_b = room.get("wol_diag") if isinstance(room.get("wol_diag"), dict) else {}
                bcast_b = str(wd_b.get("broadcast") or "255.255.255.255")
                wport_b = int(room.get("wol_port") or 9)
                pc_on = room.get("last_seen", 0.0) > 0 and (now_b - room.get("last_seen", 0.0)) < 45.0
            self._send_relay_json(200, {
                "ok": True,
                "wol_jobs": jobs,
                "mac_addr": mac_b,
                "broadcast": bcast_b,
                "wol_port": wport_b,
                "pc_online": pc_on,
            })
            return

        if route == "/api/relay/wake":
            mac_req = str(payload.get("mac_addr") or "").strip()
            if room is None:
                _relay_record_bad(ip)
                self._send_relay_json(404, {"ok": False, "error": "not_found", "message": "Код ПК не найден в облаке. Откройте Джарвис на ПК один раз."})
                return
            with room["lock"]:
                now_m = time.monotonic()
                online = room["last_seen"] > 0 and (now_m - room["last_seen"]) < 45.0
                bridge_online = room.get("last_bridge_seen", 0.0) > 0 and (now_m - room.get("last_bridge_seen", 0.0)) < 45.0
                pub_ip = room.get("public_ip") or ""
                wol_host = room.get("wol_host") or ""
                wol_target = wol_host or pub_ip
                mac_use = room.get("mac_addr") or mac_req
                wol_port = int(room.get("wol_port") or 9)
                wd = room.get("wol_diag") if isinstance(room.get("wol_diag"), dict) else {}
                cgnat = bool(wd.get("cgnat", False))
                double_nat = bool(wd.get("double_nat", False))
                broadcast_ip = str(wd.get("broadcast") or "255.255.255.255")
                req_id = secrets.token_hex(8)
                room["cmd_queue"].append({
                    "id": req_id,
                    "method": "POST",
                    "path": "/api/system",
                    "body": {"action": "wake_pc"},
                })
                room["cmd_cond"].notify_all()
                if bridge_online and mac_use:
                    room["wol_jobs"].append({
                        "id": req_id,
                        "mac_addr": mac_use,
                        "broadcast": broadcast_ip,
                        "port": wol_port,
                    })
                    room["bridge_cond"].notify_all()
            wol_sent = _send_wol_udp(wol_target, mac_use, wol_port) if (not cgnat or wol_host) else False
            if online:
                msg = "ПК уже в сети — экран пробуждён."
                can_wake = True
            elif bridge_online and mac_use:
                msg = f"Команда включения передана домашнему WoL-мосту ({broadcast_ip}:{wol_port})! Подождите 10–25 сек."
                can_wake = True
            elif wol_host and wol_sent:
                msg = f"Magic Packet отправлен на {wol_host}:{wol_port}. Убедитесь, что UDP {wol_port} проброшен до ПК."
                can_wake = True
            elif cgnat:
                msg = ("Интернет-включение заблокировано провайдером (CGNAT / серый IP). "
                       "По домашнему Wi-Fi WoL работает, а из любой точки мира нужна умная Wi-Fi розетка "
                       "(+ BIOS Restore on AC Power Loss), белый IP или домашний WoL-мост.")
                can_wake = False
            elif double_nat:
                msg = (f"Обнаружен двойной NAT дома — UDP {wol_port} отправлен на {wol_target}, "
                       "но нужно пробросить порт через оба роутера (или перевести второй в режим AP/моста).")
                can_wake = wol_sent
            else:
                msg = f"Magic Packet отправлен на {wol_target}:{wol_port}. Для срабатывания нужен проброс UDP {wol_port} на роутере."
                can_wake = wol_sent
            self._send_relay_json(200, {
                "ok": can_wake,
                "online": online,
                "bridge_online": bridge_online,
                "queued_wake": True,
                "wol_sent": wol_sent,
                "wol_target": wol_target,
                "cgnat": cgnat,
                "double_nat": double_nat,
                "broadcast": broadcast_ip,
                "mac_addr": mac_use,
                "message": msg,
            })
            return

        if room is None:
            _relay_record_bad(ip)
            self._send_relay_json(404, {
                "ok": False,
                "error": "not_found",
                "message": "ПК с таким кодом ещё не подключён. Запустите Джарвис на ПК и проверьте код в Настройках.",
            })
            return

        if route == "/api/relay/client_connect":
            with room["lock"]:
                now_m = time.monotonic()
                online = room["last_seen"] > 0 and (now_m - room["last_seen"]) < 45.0
                bridge_online = room.get("last_bridge_seen", 0.0) > 0 and (now_m - room.get("last_bridge_seen", 0.0)) < 45.0
                info_snap = dict(room.get("info") or {})
                mac_snap = room.get("mac_addr") or ""
                wol_host_snap = room.get("wol_host") or ""
                wol_diag_snap = dict(room.get("wol_diag") or {})
                disp = room.get("display_code") or _fmt_pair_code(code)
            self._send_relay_json(200, {
                "ok": True,
                "online": online,
                "wol_bridge_online": bridge_online,
                "pair_code": disp,
                "mac_addr": mac_snap,
                "wol_host": wol_host_snap,
                "wol_diag": wol_diag_snap,
                "has_wol": bool(mac_snap),
                "info": info_snap,
            })
            return

        if route == "/api/relay/client_api":
            method = str(payload.get("method") or "GET").upper().strip()
            api_path = str(payload.get("path") or "/api/ping").strip()
            req_body = payload.get("body") if isinstance(payload.get("body"), dict) else {}
            if not api_path.startswith("/api/") or len(api_path) > 320:
                self._send_relay_json(400, {"ok": False, "error": "bad_path"})
                return
            path_only = api_path.split("?", 1)[0]

            with room["lock"]:
                online = (time.monotonic() - room["last_seen"]) < 45.0
                info_snap = dict(room.get("info") or {})
                telem_snap = dict(room.get("telemetry") or {})
                apps_snap = list(room.get("apps") or [])
                custom_snap = list(room.get("custom") or [])
                work_snap = list(room.get("work_apps") or [])
                music_snap = list(room.get("music") or [])

            # Fast zero-latency cached reads for mobile UI polling
            if method == "GET":
                if path_only == "/api/ping":
                    if not online:
                        self._send_relay_json(503, {"ok": False, "error": "pc_offline"})
                        return
                    self._send_relay_json(200, {"ok": True, "version": info_snap.get("version") or "8.0", "cloud": True})
                    return
                if path_only == "/api/info":
                    if not info_snap and not online:
                        self._send_relay_json(503, {"ok": False, "error": "pc_offline"})
                        return
                    out_info = dict(info_snap)
                    out_info["cloud"] = True
                    out_info["online"] = online
                    self._send_relay_json(200, out_info)
                    return
                if path_only == "/api/telemetry":
                    if not online:
                        self._send_relay_json(503, {"ok": False, "error": "pc_offline"})
                        return
                    self._send_relay_json(200, telem_snap)
                    return
                if path_only == "/api/apps" and apps_snap:
                    self._send_relay_json(200, {
                        "platform": info_snap.get("platform") or "win32",
                        "ready": True,
                        "count": len(apps_snap),
                        "apps": apps_snap,
                        "custom": custom_snap,
                    })
                    return
                if path_only == "/api/work_apps":
                    self._send_relay_json(200, {"ok": True, "work_apps": work_snap})
                    return
                if path_only == "/api/music":
                    self._send_relay_json(200, {"ok": True, "tracks": music_snap})
                    return

            if not online:
                self._send_relay_json(503, {
                    "ok": False,
                    "error": "pc_offline",
                    "message": "ПК сейчас выключен или в спящем режиме. Нажмите «⚡ Включить ПК».",
                })
                return

            req_id = secrets.token_hex(8)
            with room["lock"]:
                room["cmd_queue"].append({
                    "id": req_id,
                    "method": method,
                    "path": api_path,
                    "body": req_body,
                })
                room["cmd_cond"].notify_all()
                deadline = time.monotonic() + 8.5
                res_entry = room["results"].pop(req_id, None)
                while res_entry is None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    room["res_cond"].wait(timeout=rem)
                    res_entry = room["results"].pop(req_id, None)

            if res_entry is None:
                self._send_relay_json(504, {"ok": False, "error": "pc_timeout", "message": "ПК не успел ответить. Проверьте интернет на ПК."})
                return
            self._send_relay_json(int(res_entry.get("code") or 200), res_entry.get("data") or {"ok": False})
            return

        self._reject_method()

    def do_POST(self):
        ip = self._client_ip()
        clean_path = self.path.split("?", 1)[0]
        if clean_path.startswith("/api/relay/"):
            ok, retry = check_rate(ip, cost=1)
            if not ok:
                self._send_relay_json(429, {"ok": False, "error": "rate_limit", "retry": retry})
                return
            self._handle_relay_post(clean_path, ip)
            return

        ok, retry = check_rate(ip, cost=3)
        if not ok:
            self._send_json(429, {"ok": False, "error": "Слишком много запросов."}, {"Retry-After": str(retry)})
            return
        if clean_path != "/api/bug-report":
            self._reject_method()
            return

        ct = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in ct:
            self._send_json(415, {"ok": False, "error": "Требуется application/json"})
            return

        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, {"ok": False, "error": "Некорректная длина запроса"})
            return
        if length <= 0 or length > BUG_MAX_BYTES:
            self._send_json(413, {"ok": False, "error": "Сообщение слишком длинное"})
            return

        # Жёсткий отдельный лимит на отправку баг-репортов (3 / 10 мин на IP)
        now = time.monotonic()
        with BUG_RATE_LOCK:
            if len(BUG_IP_HITS) > MAX_TRACKED_IPS:
                for old_ip in list(BUG_IP_HITS.keys())[: MAX_TRACKED_IPS // 4]:
                    BUG_IP_HITS.pop(old_ip, None)
            dq = BUG_IP_HITS.setdefault(ip, collections.deque())
            while dq and dq[0] < now - BUG_RATE_WINDOW:
                dq.popleft()
            if len(dq) >= BUG_RATE_MAX:
                self._send_json(429, {"ok": False, "error": "Слишком много отчётов. Подождите 10 минут."}, {"Retry-After": "600"})
                return
            dq.append(now)

        try:
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("not_dict")
        except Exception:
            self._send_json(400, {"ok": False, "error": "Некорректный JSON"})
            return

        # Ловушка для ботов (honeypot)
        if str(payload.get("website_url") or "").strip():
            self._send_json(200, {"ok": True})
            return

        def clean_txt(val, maxlen):
            s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(val or "")).strip()
            return s[:maxlen]

        contact = clean_txt(payload.get("contact"), 80)
        platform = clean_txt(payload.get("platform"), 40) or "Windows x64"
        if platform not in ("Windows x64", "macOS Apple", "Android APK", "Linux x64", "Mobile PWA", "Website"):
            platform = "Other"
        message = clean_txt(payload.get("message"), 1500)
        if len(message) < 5:
            self._send_json(400, {"ok": False, "error": "Опишите ошибку подробнее (от 5 символов)."})
            return

        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform,
            "contact": contact,
            "message": message,
        }
        try:
            with BUG_WRITE_LOCK:
                os.makedirs(DATA_DIR, exist_ok=True)
                with open(BUG_REPORTS_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception:
            self._send_json(500, {"ok": False, "error": "Ошибка сохранения отчёта"})
            return
        self._send_json(200, {"ok": True})

    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_TRACE = _reject_method

    def _serve(self, head_only: bool):
        ip = self._client_ip()
        ok, retry = check_rate(ip, cost=1)
        if not ok:
            self._send_error_plain(429, b"Too Many Requests", {"Retry-After": str(retry)})
            return

        if len(self.path) > 1024:
            self._send_error_plain(414, b"URI Too Long")
            return

        if self.path.split("?", 1)[0] == "/healthz":
            body = b'{"ok":true}'
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            return

        abs_path, info = resolve_public_file(self.path)
        if abs_path is None:
            if info in ("trap", "traversal", "bad_chars", "escape"):
                check_rate(ip, cost=25)  # fast-ban scanner bots
                self._send_error_plain(403, b"Forbidden")
            else:
                self._send_error_plain(404, b"Not Found")
            return

        ctype, _ = mimetypes.guess_type(abs_path)
        if abs_path.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif abs_path.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif abs_path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif abs_path.endswith(".exe"):
            ctype = "application/vnd.microsoft.portable-executable"
        elif abs_path.endswith(".apk"):
            ctype = "application/vnd.android.package-archive"
        elif abs_path.endswith(".gz"):
            ctype = "application/gzip"
        elif not ctype:
            ctype = "application/octet-stream"

        fsize = os.path.getsize(abs_path)
        start, end = 0, fsize - 1
        status = 200
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes=") and fsize > 0:
            try:
                spec = rng[6:].split(",")[0].strip()
                s_str, e_str = spec.split("-", 1)
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else fsize - 1
                else:
                    suffix = int(e_str)
                    start = max(0, fsize - suffix)
                    end = fsize - 1
                if start < 0 or end >= fsize or start > end:
                    self._send_error_plain(416, b"Range Not Satisfiable", {"Content-Range": f"bytes */{fsize}"})
                    return
                status = 206
            except Exception:
                start, end, status = 0, fsize - 1, 200

        length = (end - start + 1) if fsize > 0 else 0
        self.send_response(status)
        self._send_security_headers(info)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{fsize}")
        self.end_headers()

        if head_only or length == 0:
            return

        try:
            with open(abs_path, "rb") as f:
                f.seek(start)
                rem = length
                while rem > 0:
                    chunk = f.read(min(65536, rem))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    rem -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._serve(head_only=False)

    def do_HEAD(self):
        self._serve(head_only=True)


class ReusableThreadingServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, OSError)):
            return
        try:
            print("Website request error:", type(exc).__name__, exc, flush=True)
        except Exception:
            pass


def main():
    _load_relay_rooms()
    while True:
        srv = None
        try:
            srv = ReusableThreadingServer((HOST, PORT), HardenedHandler)
            print(f"J.A.R.V.I.S. Shield Server listening on http://{HOST}:{PORT} (root={ROOT})", flush=True)
            srv.serve_forever(poll_interval=0.5)
            break
        except KeyboardInterrupt:
            break
        except Exception as e:
            print("Website server recovered from:", type(e).__name__, e, flush=True)
            time.sleep(0.5)
        finally:
            if srv is not None:
                try:
                    srv.server_close()
                except Exception:
                    pass


if __name__ == "__main__":
    main()
