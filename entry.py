import base64
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DEFAULT_SESSION = os.environ.get("TMUX_SESSION", "")
TOKEN = os.environ.get("TMUX_CHAT_TOKEN", "")
HOST = os.environ.get("TMUX_CHAT_HOST", "127.0.0.1")
PORT = int(os.environ.get("TMUX_CHAT_PORT", "8765"))
LINES = int(os.environ.get("TMUX_CHAT_LINES", "400"))
GIT_HASH = os.environ.get("GIT_HASH", "unknown")
_DEFAULT_PUBKEYS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authorized_keys.pub")
_RAW_PUBKEYS_ENV = os.environ.get("TMUX_CHAT_PUBKEYS")
if _RAW_PUBKEYS_ENV is None or _RAW_PUBKEYS_ENV.strip() == "":
    AUTH_PUBKEYS_FILE = _DEFAULT_PUBKEYS_FILE
    _KEY_AUTH_EXPLICIT = False
    _KEY_AUTH_DISABLED = False
elif _RAW_PUBKEYS_ENV.strip().lower() in {"off", "none", "disabled"}:
    AUTH_PUBKEYS_FILE = ""
    _KEY_AUTH_EXPLICIT = False
    _KEY_AUTH_DISABLED = True
else:
    AUTH_PUBKEYS_FILE = _RAW_PUBKEYS_ENV.strip()
    _KEY_AUTH_EXPLICIT = True
    _KEY_AUTH_DISABLED = False
SESSION_TTL = int(os.environ.get("TMUX_CHAT_SESSION_TTL", str(30 * 86400)))
IDLE_RESET_SECONDS = 30
CHALLENGE_TTL = 60
SESSION_COOKIE = "tmux_chat_sid"
MAX_AUTH_ENTRIES = 1000
VERIFY_FAIL_WINDOW = 60
VERIFY_FAIL_MAX = 10
ACTION_CAPTURE_DELAY = 0.025
STREAM_ACTIVE_POLL = 0.08
STREAM_IDLE_POLL = 0.18
STREAM_IDLE_AFTER = 2.0
STREAM_HEARTBEAT_INTERVAL = 5.0
STREAM_ERROR_THROTTLE = 5.0
STREAM_AUTH_RECHECK = 2.0
STREAM_TOUCH_INTERVAL = 5.0
CAPTURE_CACHE_TTL = 0.05
MAX_SSE_CLIENTS = 32
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
ALLOWED_KEYS = {"Enter", "BSpace", "Escape", "C-c", "C-d", "C-s", "Tab", "Up", "Down", "Left", "Right", "BTab", "C-l"}

AUTH_LOCK = threading.Lock()
_PUBKEY_CACHE: dict[str, object] = {"sig": None, "ever_enabled": False, "keys": [], "last_err": None}
CHALLENGES: dict[str, float] = {}
SESSIONS: dict[str, dict] = {}
VERIFY_FAILS: dict[str, list[float]] = {}
ADAPT_LOCK = threading.Lock()
ADAPTED_SESSIONS: dict[str, float] = {}
_CAPTURE_SEQ_LOCK = threading.Lock()
_CAPTURE_SEQ = 0
_CAPTURE_CACHE_LOCK = threading.Lock()
CAPTURE_CACHE: dict[str, tuple[float, str, dict | None, str]] = {}
STREAM_LOCK = threading.Lock()
STREAM_COND = threading.Condition(STREAM_LOCK)
SESSION_BUMP: dict[str, int] = {}
ACTIVE_STREAMS = 0
_WARNED_XFF_PEERS: set[str] = set()
_ICON_PNG_CACHE: dict[int, bytes] = {}


def _parse_trusted_proxies(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        s = item.strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError as e:
            print(f"auth warning: invalid TMUX_CHAT_TRUST_PROXY entry {s!r}: {e}", file=sys.stderr)
    return nets


TRUSTED_PROXIES = _parse_trusted_proxies(os.environ.get("TMUX_CHAT_TRUST_PROXY", ""))


def _ip_in_nets(ip_str: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def resolve_client_ip(
    peer_ip: str,
    xff_header: str,
    trusted_proxies: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
) -> str:
    trusted = TRUSTED_PROXIES if trusted_proxies is None else trusted_proxies
    if not xff_header:
        return peer_ip
    if not trusted or not _ip_in_nets(peer_ip, trusted):
        if trusted_proxies is None:
            with AUTH_LOCK:
                should_warn = peer_ip not in _WARNED_XFF_PEERS and len(_WARNED_XFF_PEERS) < MAX_AUTH_ENTRIES
                if should_warn:
                    _WARNED_XFF_PEERS.add(peer_ip)
            if should_warn:
                print(
                    f"auth warning: received X-Forwarded-For from untrusted peer {peer_ip}; "
                    "set TMUX_CHAT_TRUST_PROXY if running behind a reverse proxy",
                    file=sys.stderr,
                )
        return peer_ip
    parts = [p.strip() for p in xff_header.split(",") if p.strip()]
    for candidate in reversed(parts):
        if not _ip_in_nets(candidate, trusted):
            return candidate
    return peer_ip


def mark_session_adapted(session: str, now: float | None = None) -> None:
    if not session:
        return
    ts = time.monotonic() if now is None else now
    with ADAPT_LOCK:
        ADAPTED_SESSIONS[session] = ts


def touch_session_adapted(session: str, now: float | None = None) -> None:
    if not session:
        return
    ts = time.monotonic() if now is None else now
    with ADAPT_LOCK:
        if session in ADAPTED_SESSIONS:
            ADAPTED_SESSIONS[session] = ts


def clear_session_adapted(session: str) -> None:
    if not session:
        return
    with ADAPT_LOCK:
        ADAPTED_SESSIONS.pop(session, None)


def release_idle_sessions(now: float | None = None) -> list[str]:
    ts = time.monotonic() if now is None else now
    expired: list[tuple[str, float]] = []
    with ADAPT_LOCK:
        for sess, last in list(ADAPTED_SESSIONS.items()):
            if ts - last >= IDLE_RESET_SECONDS:
                ADAPTED_SESSIONS.pop(sess, None)
                expired.append((sess, last))
    released: list[str] = []
    for sess, last in expired:
        try:
            subprocess.run(
                ["tmux", "set-window-option", "-t", tmux_target(sess), "-u", "window-size"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            released.append(sess)
        except subprocess.TimeoutExpired:
            print(f"idle reset timeout for session={sess}, will retry", file=sys.stderr)
            with ADAPT_LOCK:
                ADAPTED_SESSIONS.setdefault(sess, last)
    return released


def _idle_reset_loop() -> None:
    while True:
        time.sleep(5)
        try:
            release_idle_sessions()
        except Exception as e:
            print(f"idle reset error: {e}", file=sys.stderr)


class VerifyBackendError(RuntimeError):
    pass

PWA_MANIFEST = json.dumps(
    {
        "name": "tmux chat",
        "short_name": "tmux",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "display_override": ["window-controls-overlay", "standalone"],
        "background_color": "#0f1115",
        "theme_color": "#0f1115",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
            {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        ],
    },
    ensure_ascii=False,
).encode("utf-8")

SW_JS = (
    'self.addEventListener("install", () => self.skipWaiting());\n'
    'self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));\n'
    'self.addEventListener("fetch", (e) => {\n'
    '  if (e.request.method !== "GET") return;\n'
    '  e.respondWith(fetch(e.request));\n'
    '});\n'
).encode("utf-8")

ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
    '<rect width="512" height="512" fill="#0f1115"/>'
    '<rect x="72" y="96" width="368" height="320" rx="36" fill="#12161f" stroke="#2a3140" stroke-width="14"/>'
    '<rect x="79" y="103" width="118" height="306" rx="28" fill="#181b22"/>'
    '<rect x="180" y="103" width="18" height="306" fill="#181b22"/>'
    '<line x1="198" y1="100" x2="198" y2="412" stroke="#2a3140" stroke-width="12"/>'
    '<circle cx="116" cy="176" r="14" fill="#22c55e"/>'
    '<rect x="140" y="166" width="38" height="20" rx="8" fill="#3b82f6"/>'
    '<rect x="104" y="232" width="72" height="18" rx="8" fill="#334155"/>'
    '<rect x="104" y="280" width="60" height="18" rx="8" fill="#262f3d"/>'
    '<path d="M248 188 L302 232 L248 276" fill="none" stroke="#3b82f6" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>'
    '<rect x="318" y="264" width="70" height="22" rx="6" fill="#e6e9ef"/>'
    '</svg>'
).encode("utf-8")


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _encode_png_rgba(w: int, h: int, rows: list[bytes]) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rows)
    idat = zlib.compress(raw, 6)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def _render_icon_png(size: int) -> bytes:
    cached = _ICON_PNG_CACHE.get(size)
    if cached is not None:
        return cached
    s = size / 512.0
    bg = bytes((0x0F, 0x11, 0x15, 0xFF))
    panel = bytes((0x12, 0x16, 0x1F, 0xFF))
    sidebar_c = bytes((0x18, 0x1B, 0x22, 0xFF))
    border = bytes((0x2A, 0x31, 0x40, 0xFF))
    green = bytes((0x22, 0xC5, 0x5E, 0xFF))
    blue = bytes((0x3B, 0x82, 0xF6, 0xFF))
    muted1 = bytes((0x33, 0x41, 0x55, 0xFF))
    muted2 = bytes((0x26, 0x2F, 0x3D, 0xFF))
    fg = bytes((0xE6, 0xE9, 0xEF, 0xFF))

    buf = [bytearray(bg * size) for _ in range(size)]

    def fill_rect(x0: float, y0: float, x1: float, y1: float, color: bytes) -> None:
        ix0 = max(0, int(round(x0 * s)))
        iy0 = max(0, int(round(y0 * s)))
        ix1 = min(size, int(round(x1 * s)))
        iy1 = min(size, int(round(y1 * s)))
        if ix1 <= ix0 or iy1 <= iy0:
            return
        span = color * (ix1 - ix0)
        b0 = ix0 * 4
        b1 = ix1 * 4
        for y in range(iy0, iy1):
            buf[y][b0:b1] = span

    def fill_round_rect(x0: float, y0: float, x1: float, y1: float, r: float, color: bytes) -> None:
        ix0 = max(0, int(round(x0 * s)))
        iy0 = max(0, int(round(y0 * s)))
        ix1 = min(size, int(round(x1 * s)))
        iy1 = min(size, int(round(y1 * s)))
        rs = r * s
        r2 = rs * rs
        for y in range(iy0, iy1):
            cy = y + 0.5
            dy = 0.0
            if cy < y0 * s + rs:
                dy = (y0 * s + rs) - cy
            elif cy > y1 * s - rs:
                dy = cy - (y1 * s - rs)
            if dy == 0.0:
                buf[y][ix0 * 4 : ix1 * 4] = color * (ix1 - ix0)
            else:
                dx = (max(0.0, r2 - dy * dy)) ** 0.5
                lx = max(ix0, int(round(x0 * s + rs - dx)))
                rx = min(ix1, int(round(x1 * s - rs + dx)))
                if rx > lx:
                    buf[y][lx * 4 : rx * 4] = color * (rx - lx)

    def fill_circle(cx: float, cy: float, r: float, color: bytes) -> None:
        cxs, cys, rs = cx * s, cy * s, r * s
        iy0 = max(0, int(cys - rs))
        iy1 = min(size, int(cys + rs) + 1)
        r2 = rs * rs
        for y in range(iy0, iy1):
            dy = (y + 0.5) - cys
            if dy * dy <= r2:
                dx = (r2 - dy * dy) ** 0.5
                lx = max(0, int(round(cxs - dx)))
                rx = min(size, int(round(cxs + dx)))
                if rx > lx:
                    buf[y][lx * 4 : rx * 4] = color * (rx - lx)

    def draw_seg(x0: float, y0: float, x1: float, y1: float, width: float, color: bytes) -> None:
        steps = max(2, int(max(abs(x1 - x0), abs(y1 - y0)) * s * 1.5))
        r = width * 0.5
        for i in range(steps + 1):
            t = i / steps
            fill_circle(x0 + (x1 - x0) * t, y0 + (y1 - y0) * t, r, color)

    fill_round_rect(65, 89, 447, 423, 42, border)
    fill_round_rect(79, 103, 433, 409, 28, panel)
    fill_round_rect(79, 103, 196, 409, 28, sidebar_c)
    fill_rect(155, 103, 196, 409, sidebar_c)
    fill_rect(192, 103, 204, 409, border)

    fill_circle(116, 176, 14, green)
    fill_round_rect(140, 166, 178, 186, 8, blue)
    fill_round_rect(104, 232, 176, 250, 8, muted1)
    fill_round_rect(104, 280, 164, 298, 8, muted2)

    draw_seg(248, 188, 302, 232, 26, blue)
    draw_seg(302, 232, 248, 276, 26, blue)
    fill_round_rect(318, 264, 388, 286, 6, fg)

    png = _encode_png_rgba(size, size, [bytes(r) for r in buf])
    _ICON_PNG_CACHE[size] = png
    return png


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_int(b: bytes) -> bytes:
    b = b.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + _der_len(len(b)) + b


def raw_ecdsa_to_der(raw64: bytes) -> bytes:
    if len(raw64) != 64:
        raise ValueError("expected 64-byte raw ECDSA signature")
    seq = _der_int(raw64[:32]) + _der_int(raw64[32:])
    return b"\x30" + _der_len(len(seq)) + seq


def openssh_ecdsa_pub_to_pem(line: str) -> tuple[str, str, bytes]:
    parts = line.strip().split(None, 2)
    if len(parts) < 2 or parts[0] != "ecdsa-sha2-nistp256":
        raise ValueError("only ecdsa-sha2-nistp256 public keys are supported")
    blob = base64.b64decode(parts[1], validate=True)
    off = 0
    fields: list[bytes] = []
    for _ in range(3):
        if off + 4 > len(blob):
            raise ValueError("truncated ssh public key blob")
        (n,) = struct.unpack(">I", blob[off : off + 4])
        off += 4
        if off + n > len(blob):
            raise ValueError("truncated ssh public key field")
        fields.append(blob[off : off + n])
        off += n
    if fields[0] != b"ecdsa-sha2-nistp256" or fields[1] != b"nistp256":
        raise ValueError("unexpected ssh key algorithm or curve")
    point = fields[2]
    if len(point) != 65 or point[0] != 0x04:
        raise ValueError("expected 65-byte uncompressed P-256 point")
    der = P256_SPKI_PREFIX + point
    b64 = base64.b64encode(der).decode("ascii")
    pem_lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    pem = ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(pem_lines) + "\n-----END PUBLIC KEY-----\n").encode("ascii")
    fp = hashlib.sha256(pem).hexdigest()
    comment = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else "key"
    return fp, comment, pem


def spki_der_to_openssh_ecdsa_pub(der: bytes, comment: str = "") -> str:
    if not der.startswith(P256_SPKI_PREFIX):
        raise ValueError("unexpected P-256 SPKI DER prefix")
    point = der[len(P256_SPKI_PREFIX) :]
    if len(point) != 65 or point[0] != 0x04:
        raise ValueError("expected 65-byte uncompressed P-256 point")
    ssh_str = lambda b: struct.pack(">I", len(b)) + b
    blob = ssh_str(b"ecdsa-sha2-nistp256") + ssh_str(b"nistp256") + ssh_str(point)
    line = f"ecdsa-sha2-nistp256 {base64.b64encode(blob).decode('ascii')}"
    return f"{line} {comment.strip()}" if comment.strip() else line


def _log_auth_err_once(err_key: tuple[str, str], msg: str) -> None:
    with AUTH_LOCK:
        if _PUBKEY_CACHE["last_err"] == err_key:
            return
        _PUBKEY_CACHE["last_err"] = err_key
    print(msg, file=sys.stderr)


def load_pubkeys() -> tuple[bool, list[tuple[str, str, bytes]]]:
    if _KEY_AUTH_DISABLED or not AUTH_PUBKEYS_FILE:
        return False, []
    try:
        st = os.stat(AUTH_PUBKEYS_FILE)
        sig = (AUTH_PUBKEYS_FILE, st.st_mtime_ns, st.st_size)
    except OSError as e:
        with AUTH_LOCK:
            must_fail_closed = bool(_PUBKEY_CACHE["ever_enabled"]) or _KEY_AUTH_EXPLICIT
            cached_keys = list(_PUBKEY_CACHE["keys"])  # type: ignore[arg-type]
        if must_fail_closed:
            _log_auth_err_once(
                (AUTH_PUBKEYS_FILE, type(e).__name__),
                f"auth error: pubkey file unavailable {AUTH_PUBKEYS_FILE}: {e}",
            )
            return True, cached_keys
        return False, []
    with AUTH_LOCK:
        if _PUBKEY_CACHE["sig"] == sig:
            return True, list(_PUBKEY_CACHE["keys"])  # type: ignore[arg-type]
    parsed: list[tuple[str, str, bytes]] = []
    try:
        with open(AUTH_PUBKEYS_FILE, "rb") as f:
            for lineno, raw in enumerate(f, 1):
                try:
                    line = raw.decode("utf-8", errors="strict").strip()
                    if not line or line.startswith("#"):
                        continue
                    parsed.append(openssh_ecdsa_pub_to_pem(line))
                except (UnicodeDecodeError, ValueError) as line_err:
                    print(
                        f"auth warning: skipping line {lineno} in {AUTH_PUBKEYS_FILE}: {line_err}",
                        file=sys.stderr,
                    )
    except OSError as e:
        with AUTH_LOCK:
            cached_keys = list(_PUBKEY_CACHE["keys"])  # type: ignore[arg-type]
        _log_auth_err_once(
            (AUTH_PUBKEYS_FILE, type(e).__name__),
            f"auth error: cannot read pubkey file {AUTH_PUBKEYS_FILE}: {e}",
        )
        return True, cached_keys
    if not parsed:
        print(f"auth error: no valid keys in {AUTH_PUBKEYS_FILE}", file=sys.stderr)
    active_fps = {fp for fp, _, _ in parsed}
    with AUTH_LOCK:
        _PUBKEY_CACHE["sig"] = sig
        _PUBKEY_CACHE["ever_enabled"] = True
        _PUBKEY_CACHE["keys"] = parsed
        _PUBKEY_CACHE["last_err"] = None
        for sid in [sid for sid, info in SESSIONS.items() if info.get("fp") not in active_fps]:
            SESSIONS.pop(sid, None)
    return True, list(parsed)


def _prune_expired(now: float) -> None:
    for k in [k for k, exp in CHALLENGES.items() if exp <= now]:
        CHALLENGES.pop(k, None)
    for k in [k for k, v in SESSIONS.items() if v["exp"] <= now]:
        SESSIONS.pop(k, None)
    cutoff = now - VERIFY_FAIL_WINDOW
    for ip in list(VERIFY_FAILS.keys()):
        recent = [t for t in VERIFY_FAILS[ip] if t > cutoff]
        if recent:
            VERIFY_FAILS[ip] = recent
        else:
            VERIFY_FAILS.pop(ip, None)


def is_verify_rate_limited(ip: str) -> bool:
    now = time.time()
    cutoff = now - VERIFY_FAIL_WINDOW
    with AUTH_LOCK:
        recent = [t for t in VERIFY_FAILS.get(ip, []) if t > cutoff]
        if recent:
            VERIFY_FAILS[ip] = recent
        else:
            VERIFY_FAILS.pop(ip, None)
        return len(recent) >= VERIFY_FAIL_MAX


def record_verify_failure(ip: str) -> None:
    now = time.time()
    with AUTH_LOCK:
        _prune_expired(now)
        if ip not in VERIFY_FAILS and len(VERIFY_FAILS) >= MAX_AUTH_ENTRIES:
            oldest = min(VERIFY_FAILS, key=lambda k: VERIFY_FAILS[k][-1])
            VERIFY_FAILS.pop(oldest, None)
        VERIFY_FAILS.setdefault(ip, []).append(now)


def clear_verify_failures(ip: str) -> None:
    with AUTH_LOCK:
        VERIFY_FAILS.pop(ip, None)


def create_challenge() -> str:
    now = time.time()
    nonce = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        _prune_expired(now)
        if len(CHALLENGES) >= MAX_AUTH_ENTRIES:
            oldest = min(CHALLENGES, key=CHALLENGES.get)
            CHALLENGES.pop(oldest, None)
        CHALLENGES[nonce] = now + CHALLENGE_TTL
    return nonce


def consume_challenge(nonce: str) -> bool:
    if not nonce or not isinstance(nonce, str):
        return False
    now = time.time()
    with AUTH_LOCK:
        exp = CHALLENGES.pop(nonce, None)
        _prune_expired(now)
    return exp is not None and exp > now


def create_session(fp: str, key_id: str) -> str:
    now = time.time()
    sid = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        _prune_expired(now)
        if len(SESSIONS) >= MAX_AUTH_ENTRIES:
            oldest = min(SESSIONS, key=lambda k: SESSIONS[k]["exp"])
            SESSIONS.pop(oldest, None)
        SESSIONS[sid] = {"fp": fp, "key": key_id, "exp": now + SESSION_TTL}
    return sid


def valid_session(sid: str, active_fps: set[str] | None = None) -> bool:
    if not sid:
        return False
    now = time.time()
    with AUTH_LOCK:
        info = SESSIONS.get(sid)
        if not info:
            return False
        if info["exp"] <= now:
            SESSIONS.pop(sid, None)
            return False
        if active_fps is not None and info.get("fp") not in active_fps:
            SESSIONS.pop(sid, None)
            return False
        return True


def delete_session(sid: str) -> None:
    if not sid:
        return
    with AUTH_LOCK:
        SESSIONS.pop(sid, None)


def verify_signature(challenge: str, sig_b64: str) -> tuple[str, tuple[str, str] | None]:
    enabled, keys = load_pubkeys()
    if not enabled or not keys:
        return "no_keys", None
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return "invalid", None
    if len(sig_bytes) == 64:
        try:
            sig_der = raw_ecdsa_to_der(sig_bytes)
        except ValueError:
            return "invalid", None
    elif 64 < len(sig_bytes) <= 80 and sig_bytes[0] == 0x30:
        sig_der = sig_bytes
    else:
        return "invalid", None
    msg_bytes = challenge.encode("utf-8")
    with tempfile.TemporaryDirectory() as td:
        msg_path = os.path.join(td, "msg.bin")
        sig_path = os.path.join(td, "sig.der")
        pub_path = os.path.join(td, "pub.pem")
        with open(msg_path, "wb") as f:
            f.write(msg_bytes)
        with open(sig_path, "wb") as f:
            f.write(sig_der)
        for fp, comment, pub_pem in keys:
            with open(pub_path, "wb") as f:
                f.write(pub_pem)
            try:
                p = subprocess.run(
                    ["openssl", "dgst", "-sha256", "-verify", pub_path, "-signature", sig_path, msg_path],
                    capture_output=True,
                    text=True,
                )
            except OSError as e:
                print(f"auth error: verify backend unavailable: {e}", file=sys.stderr)
                raise VerifyBackendError("verify backend unavailable (openssl missing)") from e
            if p.returncode == 0:
                return "ok", (fp, comment)
    return "invalid", None


def tmux_target(session_name: str) -> str:
    return f"={session_name}:"


def _parse_int(val: str, default: int = 0) -> int:
    try:
        return int(val)
    except ValueError:
        return default


def list_sessions() -> list[dict]:
    fmt = "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_activity}\t#{window_name}\t#{pane_current_command}\t#{window_width}\t#{window_height}"
    p = subprocess.run(
        ["tmux", "list-sessions", "-F", fmt],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return []
    sessions = []
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 7)
        if len(parts) < 8:
            continue
        name, windows, attached, activity, window_name, command, width, height = parts
        sessions.append({
            "name": name,
            "windows": _parse_int(windows, 1),
            "attached": _parse_int(attached, 0),
            "activity": _parse_int(activity, 0),
            "window": window_name,
            "command": command,
            "width": _parse_int(width, 0),
            "height": _parse_int(height, 0),
        })
    return sessions


def exit_copy_mode_if_needed(target: str) -> tuple[bool, str]:
    p = subprocess.run(
        ["tmux", "display-message", "-p", "-t", target, "#{pane_mode}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return True, ""
    if p.stdout.strip() != "copy-mode":
        return True, ""
    c = subprocess.run(
        ["tmux", "send-keys", "-t", target, "-X", "cancel"],
        capture_output=True,
        text=True,
    )
    if c.returncode != 0:
        return False, c.stderr.strip() or "failed to exit copy-mode"
    return True, ""


def scroll_pane(session: str, direction: str, lines: int = 6) -> tuple[bool, str, str]:
    target = tmux_target(session)
    fmt = "#{mouse_any_flag}\t#{mouse_sgr_flag}\t#{pane_width}\t#{pane_height}\t#{pane_in_mode}\t#{alternate_on}"
    p = subprocess.run(
        ["tmux", "display-message", "-p", "-t", target, fmt],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return False, "", p.stderr.strip() or "tmux display-message failed"
    parts = p.stdout.strip().split("\t")
    if len(parts) < 6:
        return False, "", "unexpected tmux format output"
    mouse_any = parts[0] == "1"
    mouse_sgr = parts[1] == "1"
    pane_w = _parse_int(parts[2], 80)
    pane_h = _parse_int(parts[3], 24)
    in_mode = parts[4] == "1"
    alt_on = parts[5] == "1"

    if in_mode:
        cmd_name = "scroll-up" if direction == "up" else "scroll-down"
        r = subprocess.run(
            ["tmux", "send-keys", "-t", target, "-X", "-N", str(lines), cmd_name],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            return False, "", r.stderr.strip() or "tmux copy-mode scroll failed"
        return True, "copy-mode", ""

    if mouse_any:
        btn = 64 if direction == "up" else 65
        cx = max(1, pane_w // 2)
        cy = max(1, pane_h // 2)
        if mouse_sgr:
            seq = f"\x1b[<{btn};{cx};{cy}M" * lines
            r = subprocess.run(
                ["tmux", "send-keys", "-t", target, "-l", "--", seq],
                capture_output=True,
                text=True,
            )
            mode = "mouse-sgr"
        else:
            bx = 32 + min(223, cx)
            by = 32 + min(223, cy)
            raw = bytes([0x1B, 0x5B, 0x4D, 32 + btn, bx, by]) * lines
            hex_args = [f"{b:02x}" for b in raw]
            r = subprocess.run(
                ["tmux", "send-keys", "-t", target, "-H", *hex_args],
                capture_output=True,
                text=True,
            )
            mode = "mouse-x10"
        if r.returncode != 0:
            return False, "", r.stderr.strip() or "tmux wheel send failed"
        return True, mode, ""

    if alt_on:
        key = "PPage" if direction == "up" else "NPage"
        r = subprocess.run(
            ["tmux", "send-keys", "-t", target, key],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            return False, "", r.stderr.strip() or "tmux page key failed"
        return True, "page-key", ""

    if direction == "up":
        c = subprocess.run(["tmux", "copy-mode", "-e", "-t", target], capture_output=True, text=True)
        if c.returncode != 0:
            return False, "", c.stderr.strip() or "tmux copy-mode enter failed"
        r = subprocess.run(
            ["tmux", "send-keys", "-t", target, "-X", "-N", str(lines), "scroll-up"],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            return False, "", r.stderr.strip() or "tmux copy-mode scroll failed"
        return True, "copy-mode", ""
    return True, "noop", ""


def get_window_size(target: str) -> tuple[int, int]:
    p = subprocess.run(
        ["tmux", "display-message", "-p", "-t", target, "#{window_width}\t#{window_height}"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        return 0, 0
    parts = p.stdout.strip().split("\t", 1)
    if len(parts) != 2:
        return 0, 0
    return _parse_int(parts[0], 0), _parse_int(parts[1], 0)


def resolve_session(requested: str | None) -> tuple[str | None, list[dict]]:
    sessions = list_sessions()
    names = {s["name"] for s in sessions}
    if requested:
        if requested in names:
            return requested, sessions
        return None, sessions
    if DEFAULT_SESSION and DEFAULT_SESSION in names:
        return DEFAULT_SESSION, sessions
    if sessions:
        return sessions[0]["name"], sessions
    return None, []


def _next_capture_seq() -> int:
    global _CAPTURE_SEQ
    with _CAPTURE_SEQ_LOCK:
        _CAPTURE_SEQ += 1
        return _CAPTURE_SEQ


def notify_session_activity(session: str) -> None:
    if not session:
        return
    with STREAM_COND:
        if len(SESSION_BUMP) > 200 and session not in SESSION_BUMP:
            SESSION_BUMP.clear()
        SESSION_BUMP[session] = SESSION_BUMP.get(session, 0) + 1
        STREAM_COND.notify_all()


def _is_valid_session_name(name: str) -> bool:
    return bool(name) and not any(ord(c) < 32 for c in name)


def _is_session_missing_error(stderr: str) -> bool:
    msg = (stderr or "").lower()
    return any(
        needle in msg
        for needle in (
            "can't find session",
            "no server running",
            "no current client",
            "failed to connect",
        )
    )


def resolve_target_session(requested: str | None) -> str | None:
    if requested:
        return requested if _is_valid_session_name(requested) else None
    session, _ = resolve_session(None)
    return session


def capture_pane_fast(session: str, max_age: float = 0.0) -> tuple[str, dict | None, str]:
    if max_age > 0:
        now = time.monotonic()
        with _CAPTURE_CACHE_LOCK:
            cached = CAPTURE_CACHE.get(session)
            if cached is not None and (now - cached[0]) <= max_age:
                return cached[1], cached[2], cached[3]
    target = tmux_target(session)
    seq = _next_capture_seq()
    p = subprocess.run(
        [
            "tmux",
            "display-message",
            "-p",
            "-t",
            target,
            "#{window_width}\t#{window_height}",
            ";",
            "capture-pane",
            "-e",
            "-p",
            "-t",
            target,
            "-S",
            f"-{LINES}",
        ],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        err = (p.stderr or "").strip()
        if _is_session_missing_error(err):
            result: tuple[str, dict | None, str] = ("missing", None, f"会话不存在: {session}")
        else:
            result = ("error", None, err or "tmux error")
    else:
        raw = p.stdout or ""
        if "\n" in raw:
            header, body = raw.split("\n", 1)
        else:
            header, body = raw, ""
        parts = header.strip().split("\t", 1)
        width = _parse_int(parts[0], 0) if parts else 0
        height = _parse_int(parts[1], 0) if len(parts) > 1 else 0
        text = body.rstrip("\r\n")
        text_hash = hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:16]
        result = (
            "ok",
            {
                "session": session,
                "text": text,
                "hash": text_hash,
                "width": width,
                "height": height,
                "seq": seq,
            },
            "",
        )
    with _CAPTURE_CACHE_LOCK:
        if len(CAPTURE_CACHE) > 200 and session not in CAPTURE_CACHE:
            CAPTURE_CACHE.clear()
        CAPTURE_CACHE[session] = (time.monotonic(), result[0], result[1], result[2])
    return result


def _capture_after_action(session: str) -> dict | None:
    notify_session_activity(session)
    if ACTION_CAPTURE_DELAY > 0:
        time.sleep(ACTION_CAPTURE_DELAY)
    status, payload, _ = capture_pane_fast(session)
    return payload if status == "ok" else None


LOGIN_PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0f1115">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="tmux">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<title>tmux chat · 登录</title>
<style>
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; min-height: 100dvh; }
  body {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: max(16px, env(safe-area-inset-top)) 16px max(16px, env(safe-area-inset-bottom));
    background: #0f1115;
    color: #e6e9ef;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  }
  .card {
    width: 100%;
    max-width: 440px;
    background: #14171d;
    border: 1px solid #262b36;
    border-radius: 12px;
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  h1 { margin: 0; font-size: 18px; color: #f8fafc; }
  .hint { margin: 0; font-size: 12.5px; line-height: 1.5; color: #9aa4b2; }
  .file-row { display: flex; flex-direction: column; gap: 6px; }
  label.field-label { font-size: 12.5px; color: #cbd5e1; }
  input[type="file"] {
    font-size: 12.5px;
    color: #cbd5e1;
    background: #0f1115;
    border: 1px solid #2a303d;
    border-radius: 8px;
    padding: 8px;
  }
  textarea {
    width: 100%;
    min-height: 120px;
    resize: vertical;
    border-radius: 8px;
    border: 1px solid #2a303d;
    background: #0f1115;
    color: #e6e9ef;
    padding: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px;
    line-height: 1.4;
    outline: none;
  }
  textarea:focus { border-color: #3b82f6; }
  label.remember {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 13px;
    color: #cbd5e1;
    cursor: pointer;
  }
  .btn-primary {
    height: 42px;
    border: 0;
    border-radius: 8px;
    background: #3b82f6;
    color: #fff;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
  }
  .btn-primary:hover { background: #2563eb; }
  .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-ghost {
    height: 34px;
    border: 1px solid #2f3542;
    border-radius: 8px;
    background: transparent;
    color: #9aa4b2;
    font-size: 12.5px;
    cursor: pointer;
  }
  .btn-ghost:hover { background: #1e232e; color: #e6e9ef; }
  .status {
    font-size: 12.5px;
    line-height: 1.45;
    padding: 8px 10px;
    border-radius: 8px;
    background: #1b202b;
    color: #9aa4b2;
    display: none;
  }
  .status.show { display: block; }
  .status.err { background: #2b171b; color: #fca5a5; border: 1px solid #7f1d1d; }
  .status.ok { background: #13281d; color: #86efac; border: 1px solid #14532d; }
</style>
</head>
<body>
<form class="card" id="login-form">
  <h1>tmux chat 密钥登录</h1>
  <p class="hint">导入或粘贴 ECDSA P-256 私钥（支持 PKCS#8 PEM <code>.pem</code> 或未加密 OpenSSH 私钥）。私钥仅在本地浏览器用于签名验证，不会上传到服务器。</p>
  <div id="status" class="status"></div>
  <div class="file-row">
    <label class="field-label" for="key-file">选择私钥文件</label>
    <input type="file" id="key-file" accept=".pem,.key,text/plain,*/*">
  </div>
  <div class="file-row">
    <label class="field-label" for="key-text">或粘贴私钥内容</label>
    <textarea id="key-text" placeholder="粘贴 PKCS#8 PEM 或 OpenSSH P-256 私钥内容"></textarea>
  </div>
  <label class="remember">
    <input type="checkbox" id="remember" checked>
    在此浏览器记住密钥（自动免密登录）
  </label>
  <button type="submit" class="btn-primary" id="btn-login">验签登录</button>
  <button type="button" class="btn-ghost" id="btn-clear" style="display:none">清除本机已保存密钥</button>
</form>

<script>
const DB_NAME = "tmuxpage_auth";
const STORE_NAME = "keys";
const KEY_ID = "primary";

const formEl = document.getElementById("login-form");
const fileEl = document.getElementById("key-file");
const textEl = document.getElementById("key-text");
const rememberEl = document.getElementById("remember");
const loginBtn = document.getElementById("btn-login");
const clearBtn = document.getElementById("btn-clear");
const statusEl = document.getElementById("status");

function setStatus(msg, kind = "") {
  statusEl.textContent = msg;
  statusEl.className = "status show" + (kind ? " " + kind : "");
}

function b64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function loadSavedKey() {
  try {
    const db = await openDB();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const r = tx.objectStore(STORE_NAME).get(KEY_ID);
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => reject(r.error);
    });
  } catch (e) {
    return null;
  }
}

async function saveKey(key) {
  const db = await openDB();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const r = tx.objectStore(STORE_NAME).put(key, KEY_ID);
    r.onsuccess = () => resolve();
    r.onerror = () => reject(r.error);
  });
}

async function clearSavedKey() {
  const db = await openDB();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const r = tx.objectStore(STORE_NAME).delete(KEY_ID);
    r.onsuccess = () => resolve();
    r.onerror = () => reject(r.error);
  });
}

function readU32(bytes, off) {
  return (
    ((bytes[off] << 24) >>> 0) +
    (bytes[off + 1] << 16) +
    (bytes[off + 2] << 8) +
    bytes[off + 3]
  );
}

function readSshStr(bytes, state) {
  if (state.off + 4 > bytes.length) throw new Error("OpenSSH 私钥格式已截断");
  const len = readU32(bytes, state.off);
  state.off += 4;
  if (state.off + len > bytes.length) throw new Error("OpenSSH 私钥字段已截断");
  const slice = bytes.slice(state.off, state.off + len);
  state.off += len;
  return slice;
}

function bytesToAscii(b) {
  return new TextDecoder().decode(b);
}

function derLen(n) {
  if (n < 0x80) return new Uint8Array([n]);
  const arr = [];
  let v = n;
  while (v > 0) { arr.unshift(v & 0xff); v >>= 8; }
  return new Uint8Array([0x80 | arr.length, ...arr]);
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function buildP256Pkcs8(dBytes, q65) {
  let d = dBytes;
  if (d.length === 33 && d[0] === 0) d = d.slice(1);
  if (d.length > 32) throw new Error("不支持的 P-256 私钥标量长度");
  const d32 = new Uint8Array(32);
  d32.set(d, 32 - d.length);
  if (q65.length !== 65 || q65[0] !== 4) throw new Error("不支持的 P-256 公钥点格式");

  const inner = concatBytes(
    new Uint8Array([0x02, 0x01, 0x01, 0x04, 0x20]),
    d32,
    new Uint8Array([0xa1, 0x44, 0x03, 0x42, 0x00]),
    q65
  );
  const ecSeq = concatBytes(new Uint8Array([0x30]), derLen(inner.length), inner);
  const alg = new Uint8Array([
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
  ]);
  const octEc = concatBytes(new Uint8Array([0x04]), derLen(ecSeq.length), ecSeq);
  const body = concatBytes(new Uint8Array([0x02, 0x01, 0x00]), alg, octEc);
  return concatBytes(new Uint8Array([0x30]), derLen(body.length), body);
}

const PEM_DASH = "-".repeat(5);
const PKCS8_BEGIN = PEM_DASH + "BEGIN PRIVATE KEY" + PEM_DASH;
const PKCS8_END = PEM_DASH + "END PRIVATE KEY" + PEM_DASH;
const SSH_BEGIN = PEM_DASH + "BEGIN OPENSSH PRIVATE KEY" + PEM_DASH;
const SSH_END = PEM_DASH + "END OPENSSH PRIVATE KEY" + PEM_DASH;

function extractPemBlock(text, beginMarker, endMarker) {
  const s = text.indexOf(beginMarker);
  if (s === -1) return null;
  const e = text.indexOf(endMarker, s + beginMarker.length);
  if (e === -1) return null;
  return text.slice(s + beginMarker.length, e);
}

function parseOpenSshP256ToPkcs8(pem) {
  const body = extractPemBlock(pem, SSH_BEGIN, SSH_END);
  if (!body) throw new Error("无法识别的 OpenSSH 私钥格式");
  const blob = b64ToBytes(body);
  const magic = "openssh-key-v1\0";
  if (bytesToAscii(blob.slice(0, magic.length)) !== magic) {
    throw new Error("不支持的 OpenSSH 私钥头");
  }
  const st = { off: magic.length };
  const cipher = bytesToAscii(readSshStr(blob, st));
  if (cipher !== "none") {
    throw new Error("暂不支持加密的 OpenSSH 私钥，请先用无密码私钥或转换为 PKCS#8 PEM");
  }
  readSshStr(blob, st); // kdfname
  readSshStr(blob, st); // kdfoptions
  const nkeys = readU32(blob, st.off); st.off += 4;
  if (nkeys !== 1) throw new Error("仅支持单把密钥文件");
  readSshStr(blob, st); // public key blob
  const priv = readSshStr(blob, st);
  const pst = { off: 0 };
  const c1 = readU32(priv, pst.off); pst.off += 4;
  const c2 = readU32(priv, pst.off); pst.off += 4;
  if (c1 !== c2) throw new Error("私钥校验和不一致");
  const keyType = bytesToAscii(readSshStr(priv, pst));
  const curve = bytesToAscii(readSshStr(priv, pst));
  if (keyType !== "ecdsa-sha2-nistp256" || curve !== "nistp256") {
    throw new Error("仅支持 ecdsa-sha2-nistp256 (P-256) 私钥");
  }
  const q65 = readSshStr(priv, pst);
  const dBytes = readSshStr(priv, pst);
  return buildP256Pkcs8(dBytes, q65);
}

async function importPemKey(pemText) {
  const trimmed = pemText.trim();
  let pkcs8;
  if (trimmed.includes(PKCS8_BEGIN)) {
    const body = extractPemBlock(trimmed, PKCS8_BEGIN, PKCS8_END);
    if (!body) throw new Error("PKCS#8 PEM 格式无效");
    pkcs8 = b64ToBytes(body);
  } else if (trimmed.includes(SSH_BEGIN)) {
    pkcs8 = parseOpenSshP256ToPkcs8(trimmed);
  } else {
    throw new Error("请导入 PKCS#8 PEM 或未加密 OpenSSH P-256 私钥");
  }
  return await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
}

async function loginWithCryptoKey(cryptoKey, shouldSave) {
  const chResp = await fetch("/api/auth/challenge", { method: "POST" });
  if (!chResp.ok) throw new Error("获取登录挑战失败 (" + chResp.status + ")");
  const { challenge } = await chResp.json();
  const data = new TextEncoder().encode(challenge);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, data);
  const vResp = await fetch("/api/auth/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ challenge, signature: bytesToB64(sig) }),
  });
  const res = await vResp.json().catch(() => ({}));
  if (!vResp.ok) throw new Error(res.error || "验签失败 (" + vResp.status + ")");
  if (shouldSave) {
    try { await saveKey(cryptoKey); } catch (e) {}
  }
  setStatus("验证成功，正在进入...", "ok");
  location.replace("/");
}

fileEl.addEventListener("change", async () => {
  const f = fileEl.files && fileEl.files[0];
  if (!f) return;
  textEl.value = await f.text();
});

clearBtn.addEventListener("click", async () => {
  try { await clearSavedKey(); } catch (e) {}
  clearBtn.style.display = "none";
  setStatus("已清除本机保存的密钥。", "ok");
});

formEl.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!window.crypto || !window.crypto.subtle) {
    setStatus("当前浏览器上下文不支持 WebCrypto（请通过 HTTPS 或 localhost 访问）。", "err");
    return;
  }
  const pem = textEl.value.trim();
  if (!pem) {
    setStatus("请选择或粘贴私钥内容。", "err");
    return;
  }
  loginBtn.disabled = true;
  setStatus("正在签名验证...");
  try {
    const key = await importPemKey(pem);
    await loginWithCryptoKey(key, rememberEl.checked);
  } catch (err) {
    setStatus(err && err.message ? err.message : "登录失败", "err");
  } finally {
    loginBtn.disabled = false;
  }
});

(async function init() {
  if (!window.crypto || !window.crypto.subtle) {
    setStatus("当前页面不是安全上下文（需要 HTTPS 或 localhost），无法使用浏览器密钥签名。", "err");
    loginBtn.disabled = true;
    return;
  }
  const saved = await loadSavedKey();
  if (saved) {
    clearBtn.style.display = "block";
    const sp = new URLSearchParams(location.search);
    if (sp.get("manual") !== "1") {
      setStatus("检测到本机已保存密钥，正在自动登录...");
      loginBtn.disabled = true;
      try {
        await loginWithCryptoKey(saved, false);
      } catch (err) {
        setStatus("自动登录失败：" + (err && err.message ? err.message : "请重新导入密钥"), "err");
        loginBtn.disabled = false;
      }
    }
  }
})();
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
</script>
</body>
</html>
"""

PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover,interactive-widget=resizes-content">
<meta name="theme-color" content="#0f1115">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="tmux">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<title>tmux chat</title>
<style>
  * { box-sizing: border-box; }
  html {
    margin: 0;
    padding: 0;
    height: 100%;
    overflow: hidden;
    -webkit-text-size-adjust: 100%;
    text-size-adjust: 100%;
  }
  body {
    margin: 0;
    padding: 0;
    position: fixed;
    inset: 0;
    width: 100%;
    height: var(--app-h, 100%);
    overflow: hidden;
    display: flex;
    background: #0f1115;
    color: #e6e9ef;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  }

  /* Sidebar */
  #sidebar {
    width: 256px;
    flex: 0 0 256px;
    display: flex;
    flex-direction: column;
    background: #14171d;
    border-right: 1px solid #262b36;
    z-index: 30;
  }
  .sb-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: max(12px, env(safe-area-inset-top)) 12px 10px;
    border-bottom: 1px solid #262b36;
    gap: 8px;
  }
  .sb-title-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .sb-title {
    font-size: 14px;
    font-weight: 600;
    color: #f1f5f9;
    white-space: nowrap;
  }
  #sess-count {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 999px;
    background: #232834;
    color: #9aa4b2;
  }
  .sb-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .icon-btn {
    border: 1px solid #2f3542;
    background: #1c212b;
    color: #cbd5e1;
    border-radius: 6px;
    padding: 4px 7px;
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
    flex: 0 0 auto;
  }
  .icon-btn:hover { background: #262d3b; color: #fff; }
  .mobile-only { display: none; }

  .sb-search {
    padding: 8px 10px;
    border-bottom: 1px solid #1f2430;
  }
  #sess-filter {
    width: 100%;
    padding: 7px 10px;
    border-radius: 7px;
    border: 1px solid #2a303d;
    background: #0f1115;
    color: #e6e9ef;
    font-size: 13px;
    outline: none;
  }
  #sess-filter:focus { border-color: #3b82f6; }

  #session-list {
    flex: 1;
    overflow-y: auto;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .sess-item {
    width: 100%;
    text-align: left;
    border: 0;
    border-left: 3px solid transparent;
    border-radius: 7px;
    background: transparent;
    color: #d8dee9;
    padding: 9px 10px;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 4px;
    transition: background .12s ease;
  }
  .sess-item:hover { background: #1c212b; }
  .sess-item.active {
    background: #1e293b;
    border-left-color: #3b82f6;
  }
  .sess-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .sess-name-wrap {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #64748b;
    flex: 0 0 8px;
  }
  .dot.online { background: #22c55e; }
  .sess-name {
    font-size: 13.5px;
    font-weight: 600;
    color: #f1f5f9;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .win-pill {
    font-size: 11px;
    color: #94a3b8;
    background: #0f1115;
    border: 1px solid #2a303d;
    border-radius: 999px;
    padding: 0 6px;
    flex: 0 0 auto;
  }
  .sess-sub {
    font-size: 11.5px;
    color: #8b95a5;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding-left: 15px;
  }
  .sess-cmd {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sess-att {
    color: #4ade80;
    flex: 0 0 auto;
  }
  .sess-empty {
    padding: 20px 12px;
    text-align: center;
    color: #7c8798;
    font-size: 13px;
  }

  #backdrop {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.55);
    z-index: 25;
  }
  #backdrop.open { display: block; }

  /* Main Dialog Area */
  #main {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    background: #0f1115;
  }
  header {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: max(10px, env(safe-area-inset-top)) 14px 10px;
    background: #181b22;
    border-bottom: 1px solid #262b36;
    gap: 10px;
  }
  .header-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  #sess {
    font-size: 14px;
    color: #f8fafc;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  #sess-meta {
    font-size: 11.5px;
    color: #9aa4b2;
    background: #10131a;
    border: 1px solid #262b36;
    border-radius: 999px;
    padding: 2px 8px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 240px;
  }
  #sess-meta:empty { display: none; }
  .header-right {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 0 0 auto;
  }
  .font-btns {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }
  label.follow {
    display: flex;
    align-items: center;
    gap: 5px;
    color: #9aa4b2;
    font-size: 12.5px;
    white-space: nowrap;
    cursor: pointer;
    flex: 0 0 auto;
  }

  .dialog-wrap {
    position: relative;
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    background: #0f1115;
  }
  #screen {
    flex: 1;
    overflow-y: auto;
    overflow-x: hidden;
    -webkit-overflow-scrolling: touch;
    -webkit-text-size-adjust: 100%;
    text-size-adjust: 100%;
    scrollbar-gutter: stable;
    padding: 4px 6px;
    margin: 0;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: "JetBrains Mono", "Cascadia Mono", "DejaVu Sans Mono", "Liberation Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    line-height: 1.5;
    color: #e6e9ef;
  }
  .tg {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: var(--cw);
    height: 1.5em;
    line-height: 1.5;
    overflow: hidden;
    vertical-align: top;
  }
  #screen span[style*="background-color"]:not(.tg) {
    box-decoration-break: clone;
    -webkit-box-decoration-break: clone;
    padding-top: 0.16em;
    padding-bottom: 0.16em;
  }
  #screen .ln {
    min-height: 1.5em;
  }

  .bar {
    flex: 0 0 auto;
    display: flex;
    gap: 6px;
    padding: 7px 10px;
    overflow-x: auto;
    background: #14171d;
    border-top: 1px solid #262b36;
  }
  .bar button {
    flex: 0 0 auto;
    padding: 6px 10px;
    border-radius: 6px;
    border: 1px solid #2f3542;
    background: #1e232e;
    color: #d8dee9;
    font-size: 12px;
    cursor: pointer;
  }
  .bar button:hover { background: #283040; color: #fff; }
  .bar button.active { background: #283040; border-color: #3b82f6; color: #fff; }
  .bar button:disabled { opacity: 0.45; cursor: not-allowed; }

  .history-panel {
    position: absolute;
    left: 8px;
    right: 8px;
    bottom: 8px;
    max-height: min(calc(100% - 16px), 360px);
    z-index: 20;
    display: flex;
    flex-direction: column;
    background: #161922;
    border: 1px solid #2f3542;
    border-radius: 10px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);
    overflow: hidden;
  }
  .history-panel[hidden] { display: none; }
  .history-header {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 10px;
    background: #181b22;
    border-bottom: 1px solid #262b36;
  }
  .history-title {
    font-size: 13px;
    font-weight: 600;
    color: #e2e8f0;
  }
  #history-count {
    font-size: 11.5px;
    font-weight: 400;
    color: #7c8798;
    margin-left: 6px;
    font-variant-numeric: tabular-nums;
  }
  .history-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .history-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    -webkit-overflow-scrolling: touch;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .history-item {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    width: 100%;
    text-align: left;
    padding: 8px 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: #1e232e;
    color: #e2e8f0;
    font-size: 13px;
    line-height: 1.4;
    cursor: pointer;
    font-family: inherit;
  }
  .history-item:hover, .history-item:active {
    background: #283040;
    border-color: #3b82f6;
  }
  .history-idx {
    flex: 0 0 auto;
    min-width: 18px;
    color: #7c8798;
    font-size: 11.5px;
    font-variant-numeric: tabular-nums;
    padding-top: 1px;
  }
  .history-text {
    flex: 1;
    min-width: 0;
    white-space: pre-wrap;
    word-break: break-word;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .history-empty {
    padding: 18px 12px;
    text-align: center;
    color: #7c8798;
    font-size: 12.5px;
  }

  form {
    flex: 0 0 auto;
    display: flex;
    align-items: flex-end;
    gap: 8px;
    padding: 10px 12px;
    background: #181b22;
    border-top: 1px solid #262b36;
    padding-bottom: max(10px, env(safe-area-inset-bottom));
  }
  textarea {
    flex: 1;
    min-height: 44px;
    max-height: 140px;
    resize: none;
    border-radius: 8px;
    border: 1px solid #323846;
    background: #0f1115;
    color: #f1f5f9;
    padding: 10px 12px;
    font-size: 14.5px;
    line-height: 1.4;
    font-family: inherit;
    outline: none;
  }
  textarea:focus { border-color: #3b82f6; }
  textarea:disabled { opacity: 0.5; cursor: not-allowed; }
  button.send {
    height: 44px;
    padding: 0 18px;
    border: 0;
    border-radius: 8px;
    background: #3b82f6;
    color: #fff;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    flex: 0 0 auto;
  }
  button.send:hover { background: #2563eb; }
  button.send:disabled { opacity: 0.45; cursor: not-allowed; }

  @media (display-mode: window-controls-overlay) {
    header {
      -webkit-app-region: drag;
      app-region: drag;
      padding-right: max(14px, calc(100vw - env(titlebar-area-x, 0px) - env(titlebar-area-width, 100vw) + 14px));
    }
    header button, header label, header input { -webkit-app-region: no-drag; app-region: no-drag; }
    .sb-header { -webkit-app-region: drag; app-region: drag; }
    .sb-header button, .sb-header input { -webkit-app-region: no-drag; app-region: no-drag; }
  }

  /* Mobile */
  @media (max-width: 719px) {
    #sidebar {
      position: fixed;
      left: 0;
      top: 0;
      bottom: 0;
      width: min(80vw, 280px);
      transform: translateX(-100%);
      transition: transform .2s ease;
    }
    #sidebar.open { transform: translateX(0); }
    .mobile-only { display: inline-flex; align-items: center; }
    header {
      padding: max(8px, env(safe-area-inset-top)) 10px 8px;
      gap: 6px;
    }
    .header-left { gap: 6px; }
    .header-right { gap: 8px; }
    .font-btns .icon-btn { padding: 3px 6px; font-size: 11.5px; }
    label.follow { font-size: 12px; gap: 4px; }
    #sess-meta { max-width: 120px; }
    #screen {
      padding: 2px 3px;
      font-size: 12px;
    }
  }
  @media (max-width: 520px) {
    #sess-meta { display: none; }
  }
</style>
</head>
<body>
<aside id="sidebar">
  <div class="sb-header">
    <div class="sb-title-wrap">
      <span class="sb-title">tmux 会话</span>
      <span id="sess-count">0</span>
    </div>
    <div class="sb-actions">
      <button type="button" class="icon-btn" id="btn-reload-page" title="刷新整个网页 (F5)">刷新</button>
      <button type="button" class="icon-btn" id="btn-logout" title="退出登录" style="display:none">退出</button>
      <button type="button" class="icon-btn" id="btn-refresh-sess" title="刷新会话列表">↻</button>
      <button type="button" class="icon-btn mobile-only" id="btn-close-sb" title="关闭">✕</button>
    </div>
  </div>
  <div class="sb-search">
    <input type="text" id="sess-filter" placeholder="筛选会话..." autocomplete="off">
  </div>
  <div id="session-list">
    <div class="sess-empty">正在加载会话...</div>
  </div>
</aside>
<div id="backdrop"></div>

<main id="main">
  <header>
    <div class="header-left">
      <button type="button" class="icon-btn mobile-only" id="btn-open-sb">☰ 会话</button>
      <strong id="sess">未选择会话</strong>
      <span id="sess-meta"></span>
    </div>
    <div class="header-right">
      <div class="font-btns">
        <button type="button" class="icon-btn" onclick="stepFontSize(-1)" title="减小字体">A-</button>
        <button type="button" class="icon-btn" onclick="stepFontSize(1)" title="增大字体">A+</button>
      </div>
      <label class="follow" title="按浏览器显示区域自动调整 tmux 窗口列宽；取消勾选将恢复终端客户端自动宽度"><input type="checkbox" id="fit-width" checked> 适配宽度</label>
      <label class="follow"><input type="checkbox" id="follow" checked> 跟随底部</label>
    </div>
  </header>

  <div class="dialog-wrap">
    <pre id="screen" lang="en">请从左侧选择一个 tmux 会话开始对话。</pre>
    <div id="history-panel" class="history-panel" hidden>
      <div class="history-header">
        <span class="history-title">历史发送 <span id="history-count">0/20</span></span>
        <div class="history-actions">
          <button type="button" class="icon-btn" id="btn-clear-history" style="display:none">清空</button>
          <button type="button" class="icon-btn" id="btn-close-history" title="关闭">✕</button>
        </div>
      </div>
      <div id="history-list" class="history-list"></div>
    </div>
  </div>

  <div class="bar">
    <button type="button" onclick="sendKey('Escape')">Esc</button>
    <button type="button" onclick="sendKey('Tab')">Tab</button>
    <button type="button" onclick="sendKey('BSpace')" title="退格删除字符">⌫ 退格</button>
    <button type="button" onclick="sendKey('Enter')">↵ 回车</button>
    <button type="button" onclick="sendKey('Up')">↑</button>
    <button type="button" onclick="sendKey('Down')">↓</button>
    <button type="button" onclick="sendKey('Left')">←</button>
    <button type="button" onclick="sendKey('Right')">→</button>
    <button type="button" onclick="scrollHistory('up', 6)" title="向上滚动历史（自动适配 TUI 滚轮 / tmux 回溯）">⇞ 上翻</button>
    <button type="button" onclick="scrollHistory('down', 6)" title="向下滚动历史（自动适配 TUI 滚轮 / tmux 回溯）">⇟ 下翻</button>
    <button type="button" onclick="sendKey('C-c')">Ctrl+C</button>
    <button type="button" onclick="sendKey('C-d')">Ctrl+D</button>
    <button type="button" onclick="sendKey('C-s')">Ctrl+S</button>
    <button type="button" id="btn-send-history" title="查看最近 20 条历史发送，点击填入编辑框">历史发送</button>
  </div>

  <form onsubmit="return onSend(event)">
    <textarea id="msg" placeholder="向当前会话发送消息（Ctrl+Enter 发送，回车换行不误发）" disabled></textarea>
    <button class="send" id="btn-send" type="submit" disabled>发送</button>
  </form>
</main>

<script>
const params = new URLSearchParams(location.search);
const token = params.get("token") || "";
const STORAGE_KEY = "tmux_chat_session";
const FIT_WIDTH_KEY = "tmux_chat_fit_width";
const FONT_SIZE_KEY = "tmux_chat_font_size";
const SEND_HISTORY_KEY = "tmux_chat_send_history";
const SEND_HISTORY_MAX = 20;
const FONT_MIN = 9;
const FONT_MAX = 22;

const sidebar = document.getElementById("sidebar");
const backdrop = document.getElementById("backdrop");
const sessListEl = document.getElementById("session-list");
const sessCountEl = document.getElementById("sess-count");
const sessFilterEl = document.getElementById("sess-filter");
const sessTitleEl = document.getElementById("sess");
const sessMetaEl = document.getElementById("sess-meta");
const screenEl = document.getElementById("screen");
const fitWidthEl = document.getElementById("fit-width");
const followEl = document.getElementById("follow");
const msgEl = document.getElementById("msg");
const sendBtn = document.getElementById("btn-send");
const historyPanelEl = document.getElementById("history-panel");
const historyListEl = document.getElementById("history-list");
const historyCountEl = document.getElementById("history-count");
const historyBtn = document.getElementById("btn-send-history");
const clearHistoryBtn = document.getElementById("btn-clear-history");
const closeHistoryBtn = document.getElementById("btn-close-history");

let sessions = [];
let currentSession = "";
let lastText = "";
let lastHash = "";
let lastAppliedSeq = 0;
let renderedLines = [];
let captureSeq = 0;
let captureInFlight = false;
let streamSource = null;
let streamConnected = false;
let streamRetryTimer = null;
let resizeTimer = null;
let charMeasurer = null;
let lastScreenWidth = 0;
let lastFontKey = "";
let resumeRetryUntil = 0;
let hadCaptureError = false;
const BOX_RE = /[\u2500-\u259F]+/g;
const drafts = new Map();
const lastSyncedCols = new Map();

try {
  fitWidthEl.checked = localStorage.getItem(FIT_WIDTH_KEY) !== "0";
} catch (e) {}

function apiUrl(path, extra = {}) {
  const sp = new URLSearchParams();
  if (token) sp.set("token", token);
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, v);
  }
  const q = sp.toString();
  return q ? `${path}?${q}` : path;
}

function setDrawer(open) {
  sidebar.classList.toggle("open", open);
  backdrop.classList.toggle("open", open);
}

function setComposerEnabled(enabled) {
  msgEl.disabled = !enabled;
  sendBtn.disabled = !enabled;
  document.querySelectorAll(".bar button").forEach((btn) => {
    btn.disabled = !enabled;
  });
  if (!enabled) setHistoryOpen(false);
}

function recordSendHistory(list, text, max = SEND_HISTORY_MAX) {
  const src = Array.isArray(list) ? list : [];
  if (typeof text !== "string" || !text.trim()) return src.slice(0, max);
  const next = [text, ...src.filter((item) => typeof item === "string" && item !== text)];
  return next.slice(0, max);
}

function loadSendHistory() {
  try {
    const raw = localStorage.getItem(SEND_HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => typeof item === "string" && item.trim())
      .slice(0, SEND_HISTORY_MAX);
  } catch (e) {
    return [];
  }
}

function saveSendHistory(list) {
  try {
    localStorage.setItem(SEND_HISTORY_KEY, JSON.stringify(list.slice(0, SEND_HISTORY_MAX)));
  } catch (e) {}
}

let sendHistory = loadSendHistory();

function renderSendHistory() {
  historyCountEl.textContent = `${sendHistory.length}/${SEND_HISTORY_MAX}`;
  clearHistoryBtn.style.display = sendHistory.length ? "inline-flex" : "none";
  historyListEl.replaceChildren();
  if (!sendHistory.length) {
    const empty = document.createElement("div");
    empty.className = "history-empty";
    empty.textContent = "暂无历史发送记录";
    historyListEl.appendChild(empty);
    return;
  }
  sendHistory.forEach((text, i) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "history-item";
    const idx = document.createElement("span");
    idx.className = "history-idx";
    idx.textContent = String(i + 1);
    const body = document.createElement("span");
    body.className = "history-text";
    body.textContent = text;
    btn.appendChild(idx);
    btn.appendChild(body);
    btn.addEventListener("click", () => {
      msgEl.value = text;
      if (currentSession) drafts.set(currentSession, text);
      autoResize();
      setHistoryOpen(false);
      msgEl.focus();
      msgEl.setSelectionRange(text.length, text.length);
    });
    historyListEl.appendChild(btn);
  });
}

function setHistoryOpen(open) {
  if (open) {
    sendHistory = loadSendHistory();
    renderSendHistory();
    historyPanelEl.hidden = false;
    historyBtn.classList.add("active");
  } else {
    historyPanelEl.hidden = true;
    historyBtn.classList.remove("active");
  }
}

function autoResize() {
  msgEl.style.height = "auto";
  const h = Math.min(140, Math.max(44, msgEl.scrollHeight));
  msgEl.style.height = h + "px";
}

function updateHeader() {
  if (!currentSession) {
    sessTitleEl.textContent = "未选择会话";
    sessMetaEl.textContent = "";
    setComposerEnabled(false);
    return;
  }
  sessTitleEl.textContent = currentSession;
  const info = sessions.find((s) => s.name === currentSession);
  if (info) {
    const parts = [];
    if (info.command) parts.push(info.command);
    if (info.window && info.window !== info.command) parts.push(info.window);
    parts.push(`${info.windows} 窗口`);
    if (info.width > 0 && info.height > 0) parts.push(`${info.width}×${info.height}`);
    sessMetaEl.textContent = parts.join(" · ");
  } else {
    sessMetaEl.textContent = "";
  }
  setComposerEnabled(true);
}

function updateSessionSize(name, width, height) {
  const info = sessions.find((s) => s.name === name);
  if (!info || !width || !height) return false;
  const changed = info.width !== width || info.height !== height;
  info.width = width;
  info.height = height;
  return changed;
}

function measureMetrics() {
  const cs = getComputedStyle(screenEl);
  lastFontKey = cs.fontSize + "|" + cs.fontFamily;
  if (!charMeasurer) {
    charMeasurer = document.createElement("span");
    charMeasurer.style.position = "fixed";
    charMeasurer.style.visibility = "hidden";
    charMeasurer.style.pointerEvents = "none";
    charMeasurer.style.top = "-9999px";
    charMeasurer.style.left = "-9999px";
    charMeasurer.style.whiteSpace = "pre";
    charMeasurer.style.webkitTextSizeAdjust = "100%";
    charMeasurer.style.textSizeAdjust = "100%";
    charMeasurer.setAttribute("lang", "en");
    document.body.appendChild(charMeasurer);
  }
  charMeasurer.style.fontFamily = cs.fontFamily;
  charMeasurer.style.fontSize = cs.fontSize;
  charMeasurer.style.fontWeight = cs.fontWeight;
  charMeasurer.style.fontStyle = cs.fontStyle;
  charMeasurer.style.letterSpacing = cs.letterSpacing;
  charMeasurer.textContent = "0".repeat(100);
  const asciiW = charMeasurer.getBoundingClientRect().width / 100;
  charMeasurer.textContent = "中".repeat(50);
  const cjkW = charMeasurer.getBoundingClientRect().width / 50;
  const cellW = Math.max(asciiW, cjkW / 2);
  if (!cellW) return null;
  screenEl.style.setProperty("--cw", cellW.toFixed(3) + "px");
  const innerW = screenEl.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
  if (innerW <= 0) return null;
  return {
    cols: Math.max(20, Math.min(400, Math.floor((innerW - 4) / cellW) - 1)),
    cellW,
  };
}

const ANSI_16 = [
  "#334155", "#f87171", "#4ade80", "#fbbf24", "#60a5fa", "#c084fc", "#22d3ee", "#e2e8f0",
  "#64748b", "#fca5a5", "#86efac", "#fde047", "#93c5fd", "#d8b4fe", "#67e8f9", "#f8fafc",
];
const ANSI_CUBE = [0, 95, 135, 175, 215, 255];
const ANSI_RE = /\x1b\[([0-9;:]*)([@-~])/g;

function ansi256(n) {
  if (n < 0 || n > 255) return null;
  if (n < 16) return ANSI_16[n];
  if (n < 232) {
    const v = n - 16;
    const r = ANSI_CUBE[Math.floor(v / 36)];
    const g = ANSI_CUBE[Math.floor((v % 36) / 6)];
    const b = ANSI_CUBE[v % 6];
    return `rgb(${r},${g},${b})`;
  }
  const gray = 8 + (n - 232) * 10;
  return `rgb(${gray},${gray},${gray})`;
}

function emptySgr() {
  return { fg: "", bg: "", bold: false, dim: false, italic: false, underline: false, strike: false, inv: false };
}

function applySgr(st, rawParams) {
  if (!rawParams) { Object.assign(st, emptySgr()); return; }
  const tokens = rawParams.split(";");
  const toInt = (x) => (x === "" || x === undefined ? 0 : parseInt(x, 10));
  const rgbStr = (r, g, b) => {
    const cr = Math.max(0, Math.min(255, r || 0));
    const cg = Math.max(0, Math.min(255, g || 0));
    const cb = Math.max(0, Math.min(255, b || 0));
    return `rgb(${cr},${cg},${cb})`;
  };
  for (let i = 0; i < tokens.length; i++) {
    const sub = tokens[i].split(":");
    const c = toInt(sub[0]);
    if (c === 0 || Number.isNaN(c)) Object.assign(st, emptySgr());
    else if (c === 1) st.bold = true;
    else if (c === 2) st.dim = true;
    else if (c === 3) st.italic = true;
    else if (c === 4) st.underline = sub.length > 1 ? toInt(sub[1]) !== 0 : true;
    else if (c === 7) st.inv = true;
    else if (c === 9) st.strike = true;
    else if (c === 22) { st.bold = false; st.dim = false; }
    else if (c === 23) st.italic = false;
    else if (c === 24) st.underline = false;
    else if (c === 27) st.inv = false;
    else if (c === 29) st.strike = false;
    else if (c >= 30 && c <= 37) st.fg = ANSI_16[c - 30];
    else if (c === 39) st.fg = "";
    else if (c >= 40 && c <= 47) st.bg = ANSI_16[c - 40];
    else if (c === 49) st.bg = "";
    else if (c >= 90 && c <= 97) st.fg = ANSI_16[c - 90 + 8];
    else if (c >= 100 && c <= 107) st.bg = ANSI_16[c - 100 + 8];
    else if (c === 38 || c === 48) {
      const isFg = c === 38;
      if (sub.length > 1) {
        const mode = toInt(sub[1]);
        if (mode === 5 && sub.length >= 3) {
          const col = ansi256(toInt(sub[2]));
          if (col) { if (isFg) st.fg = col; else st.bg = col; }
        } else if (mode === 2 && sub.length >= 6) {
          const col = rgbStr(toInt(sub[3]), toInt(sub[4]), toInt(sub[5]));
          if (isFg) st.fg = col; else st.bg = col;
        } else if (mode === 2 && sub.length === 5) {
          const col = rgbStr(toInt(sub[2]), toInt(sub[3]), toInt(sub[4]));
          if (isFg) st.fg = col; else st.bg = col;
        }
      } else {
        const mode = toInt(tokens[i + 1]);
        if (mode === 5 && i + 2 < tokens.length) {
          const col = ansi256(toInt(tokens[i + 2]));
          if (col) { if (isFg) st.fg = col; else st.bg = col; }
          i += 2;
        } else if (mode === 2 && i + 4 < tokens.length) {
          const col = rgbStr(toInt(tokens[i + 2]), toInt(tokens[i + 3]), toInt(tokens[i + 4]));
          if (isFg) st.fg = col; else st.bg = col;
          i += 4;
        }
      }
    }
  }
}

function sgrStyle(st) {
  let fg = st.fg;
  let bg = st.bg;
  if (st.inv) {
    const tmp = fg || "#e6e9ef";
    fg = bg || "#0f1115";
    bg = tmp;
  }
  const css = [];
  if (fg) css.push("color:" + fg);
  if (bg) css.push("background-color:" + bg);
  if (st.bold) css.push("font-weight:600");
  if (st.dim) css.push("opacity:0.65");
  if (st.italic) css.push("font-style:italic");
  if (st.underline && st.strike) css.push("text-decoration:underline line-through");
  else if (st.underline) css.push("text-decoration:underline");
  else if (st.strike) css.push("text-decoration:line-through");
  return css.join(";");
}

function cloneSgr(st) {
  return {
    fg: st.fg,
    bg: st.bg,
    bold: st.bold,
    dim: st.dim,
    italic: st.italic,
    underline: st.underline,
    strike: st.strike,
    inv: st.inv,
  };
}

function sgrKey(st) {
  return `${st.fg}|${st.bg}|${st.bold ? 1 : 0}${st.dim ? 1 : 0}${st.italic ? 1 : 0}${st.underline ? 1 : 0}${st.strike ? 1 : 0}${st.inv ? 1 : 0}`;
}

function findHeadShift(prevLines, rawLines, emptyStartKey, maxShift = 20) {
  if (!prevLines.length || !rawLines.length) return 0;
  const checkCount = Math.min(3, rawLines.length);
  const limit = Math.min(maxShift, prevLines.length - checkCount);
  if (limit < 1) return 0;
  let hasNonEmpty = false;
  for (let j = 0; j < checkCount; j++) {
    if (rawLines[j].length > 0) {
      hasNonEmpty = true;
      break;
    }
  }
  if (!hasNonEmpty) return 0;
  for (let k = 1; k <= limit; k++) {
    if (prevLines[k].startKey !== emptyStartKey) continue;
    let matched = true;
    for (let j = 0; j < checkCount; j++) {
      if (prevLines[k + j].raw !== rawLines[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return k;
  }
  return 0;
}

function setScreenMessage(msg) {
  renderedLines = [];
  lastText = "";
  lastHash = "";
  screenEl.textContent = msg;
}

function renderLineFragment(raw, st) {
  const frag = document.createDocumentFragment();
  let last = 0;
  ANSI_RE.lastIndex = 0;
  let m;
  while ((m = ANSI_RE.exec(raw)) !== null) {
    if (m.index > last) {
      appendStyledChunk(frag, raw.slice(last, m.index), sgrStyle(st));
    }
    if (m[2] === "m") applySgr(st, m[1]);
    last = m.index + m[0].length;
  }
  if (last < raw.length) {
    appendStyledChunk(frag, raw.slice(last), sgrStyle(st));
  }
  if (frag.childNodes.length === 0) {
    frag.appendChild(document.createElement("br"));
  }
  return frag;
}

function appendStyledChunk(frag, chunk, cssText) {
  let last = 0;
  BOX_RE.lastIndex = 0;
  let m;
  while ((m = BOX_RE.exec(chunk)) !== null) {
    if (m.index > last) {
      const seg = chunk.slice(last, m.index);
      if (cssText) {
        const s = document.createElement("span");
        s.setAttribute("style", cssText);
        s.textContent = seg;
        frag.appendChild(s);
      } else {
        frag.appendChild(document.createTextNode(seg));
      }
    }
    const run = m[0];
    for (let i = 0; i < run.length; i++) {
      const span = document.createElement("span");
      span.className = "tg";
      if (cssText) span.setAttribute("style", cssText);
      span.textContent = run[i];
      frag.appendChild(span);
    }
    last = m.index + run.length;
  }
  if (last < chunk.length) {
    const seg = chunk.slice(last);
    if (cssText) {
      const s = document.createElement("span");
      s.setAttribute("style", cssText);
      s.textContent = seg;
      frag.appendChild(s);
    } else {
      frag.appendChild(document.createTextNode(seg));
    }
  }
}

function renderScreen(text) {
  const cs = getComputedStyle(screenEl);
  const fk = cs.fontSize + "|" + cs.fontFamily;
  if (fk !== lastFontKey || !screenEl.style.getPropertyValue("--cw")) {
    measureMetrics();
  }
  if (renderedLines.length === 0 && screenEl.childNodes.length > 0) {
    screenEl.textContent = "";
  }
  const rawLines = text.split("\n");
  const st = emptySgr();
  const emptyKey = sgrKey(st);
  const shift = findHeadShift(renderedLines, rawLines, emptyKey, 20);
  if (shift > 0) {
    for (let k = 0; k < shift; k++) {
      renderedLines[k].el.remove();
    }
    renderedLines.splice(0, shift);
  }
  let appendFrag = null;
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const startKey = sgrKey(st);
    const prev = i < renderedLines.length ? renderedLines[i] : null;
    if (prev && prev.raw === raw && prev.startKey === startKey) {
      Object.assign(st, prev.endState);
      continue;
    }
    const frag = renderLineFragment(raw, st);
    const endState = cloneSgr(st);
    if (prev) {
      prev.el.replaceChildren(frag);
      prev.raw = raw;
      prev.startKey = startKey;
      prev.endState = endState;
    } else {
      const el = document.createElement("div");
      el.className = "ln";
      el.appendChild(frag);
      if (!appendFrag) appendFrag = document.createDocumentFragment();
      appendFrag.appendChild(el);
      renderedLines.push({ el, raw, startKey, endState });
    }
  }
  if (appendFrag) screenEl.appendChild(appendFrag);
  while (renderedLines.length > rawLines.length) {
    const removed = renderedLines.pop();
    removed.el.remove();
  }
}

async function syncWidth(force = false) {
  if (!currentSession || !fitWidthEl.checked) return false;
  const metrics = measureMetrics();
  const cols = metrics ? metrics.cols : null;
  if (!cols) return false;
  const target = currentSession;
  const info = sessions.find((s) => s.name === target);
  if (!force && lastSyncedCols.get(target) === cols) return false;
  if (!force && info && info.width === cols) {
    lastSyncedCols.set(target, cols);
    return false;
  }
  try {
    const r = await fetch(apiUrl("/api/resize"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session: target, cols }),
    });
    if (!r.ok) {
      if (handleUnauthorized(r)) return false;
      console.warn("resize failed", r.status);
      return false;
    }
    const d = await r.json();
    lastSyncedCols.set(target, cols);
    if (d.width && d.height) {
      updateSessionSize(target, d.width, d.height);
      if (target === currentSession) updateHeader();
    }
    if (d.capture) {
      applyCapturePayload(target, d.capture);
    } else if (target === currentSession && !streamConnected) {
      refreshCapture(true);
    }
    return true;
  } catch (e) {
    console.warn("resize error", e);
    return false;
  }
}

async function resetWidth() {
  if (!currentSession) return;
  const target = currentSession;
  lastSyncedCols.delete(target);
  try {
    const r = await fetch(apiUrl("/api/resize"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session: target, reset: true }),
    });
    if (!r.ok) {
      console.warn("reset width failed", r.status);
      return;
    }
    const d = await r.json();
    if (d.width && d.height) {
      updateSessionSize(target, d.width, d.height);
      if (target === currentSession) updateHeader();
    }
    if (d.capture) {
      applyCapturePayload(target, d.capture);
    } else if (target === currentSession && !streamConnected) {
      refreshCapture(true);
    }
  } catch (e) {
    console.warn("reset width error", e);
  }
}

function releaseSessionBeacon(name) {
  if (!name || !lastSyncedCols.has(name)) return;
  lastSyncedCols.delete(name);
  const info = sessions.find((s) => s.name === name);
  if (info) info.width = 0;
  const url = apiUrl("/api/resize");
  const payload = JSON.stringify({ session: name, reset: true });
  try {
    if (navigator.sendBeacon) {
      const ok = navigator.sendBeacon(url, new Blob([payload], { type: "application/json" }));
      if (ok) return;
    }
  } catch (e) {}
  try {
    fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
      keepalive: true,
    }).catch(() => {});
  } catch (e) {}
}

async function clearSavedKeyLocal() {
  return await new Promise((resolve) => {
    try {
      const req = indexedDB.open("tmuxpage_auth", 1);
      req.onsuccess = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("keys")) { resolve(); return; }
        const tx = db.transaction("keys", "readwrite");
        tx.objectStore("keys").delete("primary");
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      };
      req.onerror = () => resolve();
    } catch (e) {
      resolve();
    }
  });
}

function handleUnauthorized(r) {
  if (r.status === 401) {
    location.reload();
    return true;
  }
  return false;
}

function renderSessions() {
  const kw = sessFilterEl.value.trim().toLowerCase();
  const filtered = kw
    ? sessions.filter((s) =>
        s.name.toLowerCase().includes(kw) ||
        (s.command || "").toLowerCase().includes(kw) ||
        (s.window || "").toLowerCase().includes(kw)
      )
    : sessions;

  sessCountEl.textContent = String(sessions.length);
  sessListEl.textContent = "";

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "sess-empty";
    empty.textContent = sessions.length === 0 ? "暂无运行中的 tmux 会话" : "没有匹配的会话";
    sessListEl.appendChild(empty);
    return;
  }

  for (const s of filtered) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sess-item" + (s.name === currentSession ? " active" : "");
    btn.addEventListener("click", () => selectSession(s.name));

    const row = document.createElement("div");
    row.className = "sess-row";

    const nameWrap = document.createElement("div");
    nameWrap.className = "sess-name-wrap";

    const dot = document.createElement("span");
    dot.className = "dot" + (s.attached > 0 ? " online" : "");

    const nameEl = document.createElement("span");
    nameEl.className = "sess-name";
    nameEl.textContent = s.name;

    nameWrap.appendChild(dot);
    nameWrap.appendChild(nameEl);

    const winPill = document.createElement("span");
    winPill.className = "win-pill";
    winPill.textContent = `${s.windows}w`;

    row.appendChild(nameWrap);
    row.appendChild(winPill);

    const sub = document.createElement("div");
    sub.className = "sess-sub";

    const cmd = document.createElement("span");
    cmd.className = "sess-cmd";
    cmd.textContent = s.window && s.window !== s.command
      ? `${s.command} · ${s.window}`
      : (s.command || s.window || "");
    sub.appendChild(cmd);

    if (s.attached > 0) {
      const att = document.createElement("span");
      att.className = "sess-att";
      att.textContent = "已连接";
      sub.appendChild(att);
    }

    btn.appendChild(row);
    btn.appendChild(sub);
    sessListEl.appendChild(btn);
  }
}

function armResumeSync() {
  resumeRetryUntil = Date.now() + 6000;
  if (currentSession && fitWidthEl.checked && !document.hidden) {
    syncWidth(true);
  }
}

function selectSession(name, closeDrawer = true) {
  if (currentSession) {
    drafts.set(currentSession, msgEl.value);
    if (currentSession !== (name || "") && lastSyncedCols.has(currentSession)) {
      releaseSessionBeacon(currentSession);
    }
  }
  currentSession = name || "";
  msgEl.value = currentSession ? (drafts.get(currentSession) || "") : "";
  autoResize();

  if (currentSession) {
    try { localStorage.setItem(STORAGE_KEY, currentSession); } catch (e) {}
    const url = new URL(location.href);
    url.searchParams.set("session", currentSession);
    if (token) url.searchParams.set("token", token);
    history.replaceState(null, "", url.toString());
  }

  lastText = "";
  lastHash = "";
  lastAppliedSeq = 0;
  stopStream();
  updateHeader();
  renderSessions();
  if (closeDrawer) setDrawer(false);

  if (currentSession) {
    setScreenMessage("加载中...");
    startStream();
    if (typeof EventSource === "undefined") {
      refreshCapture(true);
    }
    if (fitWidthEl.checked) armResumeSync();
  } else {
    setScreenMessage("请从左侧选择一个 tmux 会话开始对话。");
  }
}

async function loadSessions() {
  if (document.hidden) return;
  try {
    const r = await fetch(apiUrl("/api/sessions"));
    if (handleUnauthorized(r)) return;
    if (!r.ok) return;
    const d = await r.json();
    sessions = Array.isArray(d.sessions) ? d.sessions : [];

    if (!currentSession && sessions.length > 0) {
      const names = new Set(sessions.map((s) => s.name));
      const fromUrl = params.get("session") || "";
      let fromStorage = "";
      try { fromStorage = localStorage.getItem(STORAGE_KEY) || ""; } catch (e) {}

      let initial = "";
      if (fromUrl && names.has(fromUrl)) initial = fromUrl;
      else if (fromStorage && names.has(fromStorage)) initial = fromStorage;
      else if (d.default_session && names.has(d.default_session)) initial = d.default_session;
      else initial = sessions[0].name;

      selectSession(initial, false);
      return;
    }

    renderSessions();
    updateHeader();
  } catch (e) {}
}

let lastScrollTop = 0;
let isAutoScrolling = false;
let touchStartY = null;

function scrollScreenToBottom() {
  isAutoScrolling = true;
  screenEl.scrollTop = screenEl.scrollHeight;
  lastScrollTop = screenEl.scrollTop;
  setTimeout(() => { isAutoScrolling = false; }, 0);
}

function applyCapturePayload(target, d) {
  if (!d || target !== currentSession) return;
  if (d.seq && d.seq < lastAppliedSeq) return;
  if (d.seq) lastAppliedSeq = d.seq;
  if (d.width && d.height && updateSessionSize(target, d.width, d.height)) {
    updateHeader();
  }
  if (hadCaptureError) {
    hadCaptureError = false;
    resumeRetryUntil = Date.now() + 6000;
  }
  if (fitWidthEl.checked && !document.hidden && d.width && Date.now() < resumeRetryUntil) {
    const m = measureMetrics();
    if (m && d.width !== m.cols) syncWidth(true);
  }
  if (d.unchanged) return;
  if (d.hash && d.hash === lastHash && d.text === lastText) return;
  lastHash = d.hash || "";
  lastText = d.text;
  renderScreen(d.text || "(空)");
  if (followEl.checked) {
    scrollScreenToBottom();
  } else {
    lastScrollTop = screenEl.scrollTop;
  }
}

function stopStream() {
  if (streamRetryTimer) {
    clearTimeout(streamRetryTimer);
    streamRetryTimer = null;
  }
  if (streamSource) {
    streamSource.close();
    streamSource = null;
  }
  streamConnected = false;
}

function startStream() {
  stopStream();
  if (!currentSession || document.hidden || typeof EventSource === "undefined") return;
  const target = currentSession;
  const es = new EventSource(apiUrl("/api/stream", { session: target, fit: fitWidthEl.checked ? "1" : "0" }));
  streamSource = es;
  es.onopen = () => {
    if (es !== streamSource) return;
    streamConnected = true;
    hadCaptureError = false;
  };
  es.addEventListener("frame", (ev) => {
    if (es !== streamSource) return;
    try {
      applyCapturePayload(target, JSON.parse(ev.data));
    } catch (e) {}
  });
  es.addEventListener("gone", (ev) => {
    if (es !== streamSource) return;
    stopStream();
    let msg = `会话不存在: ${target}`;
    try {
      const d = JSON.parse(ev.data);
      if (d && d.error) msg = d.error;
    } catch (e) {}
    setScreenMessage(msg);
    loadSessions();
  });
  es.addEventListener("unauthorized", () => {
    stopStream();
    location.reload();
  });
  es.onerror = () => {
    if (es !== streamSource) return;
    streamConnected = false;
    hadCaptureError = true;
    if (typeof EventSource !== "undefined" && es.readyState === EventSource.CLOSED) {
      console.warn("SSE stream closed, falling back to polling and retrying in 15s");
      stopStream();
      streamRetryTimer = setTimeout(() => {
        streamRetryTimer = null;
        if (currentSession && !document.hidden && !streamSource) startStream();
      }, 15000);
    }
  };
}

async function refreshCapture(force = false) {
  if (!currentSession) return;
  if (document.hidden && !force) return;
  if (!force && streamConnected) return;
  if (captureInFlight && !force) return;

  const target = currentSession;
  const seq = ++captureSeq;
  captureInFlight = true;
  try {
    const r = await fetch(
      apiUrl("/api/capture", {
        session: target,
        fit: fitWidthEl.checked ? "1" : "0",
        hash: force ? "" : lastHash,
      })
    );
    if (seq !== captureSeq || target !== currentSession) return;
    if (handleUnauthorized(r)) return;
    if (r.status === 404) {
      const err = await r.json().catch(() => ({}));
      setScreenMessage(err.error || `会话不存在: ${target}`);
      loadSessions();
      return;
    }
    if (!r.ok) return;
    const d = await r.json();
    if (seq !== captureSeq || target !== currentSession) return;
    applyCapturePayload(target, d);
  } catch (e) {
    hadCaptureError = true;
  } finally {
    if (seq === captureSeq) captureInFlight = false;
  }
}

async function sendText(text, enter) {
  if (!currentSession) return;
  followEl.checked = true;
  const target = currentSession;
  const r = await fetch(apiUrl("/api/send"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session: target, text, enter, fit: fitWidthEl.checked ? 1 : 0 }),
  });
  if (handleUnauthorized(r)) return;
  const d = await r.json().catch(() => null);
  if (d && d.capture) {
    applyCapturePayload(target, d.capture);
  } else if (!streamConnected) {
    refreshCapture(true);
  }
}

async function sendKey(key) {
  if (!currentSession) return;
  if (key === "Enter") followEl.checked = true;
  const target = currentSession;
  const r = await fetch(apiUrl("/api/key"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session: target, key, fit: fitWidthEl.checked ? 1 : 0 }),
  });
  if (handleUnauthorized(r)) return;
  const d = await r.json().catch(() => null);
  if (d && d.capture) {
    applyCapturePayload(target, d.capture);
  } else if (!streamConnected) {
    refreshCapture(true);
  }
}

let lastWheelScrollTs = 0;
async function scrollHistory(dir, lines = 6) {
  if (!currentSession) return;
  if (dir === "up") followEl.checked = false;
  const target = currentSession;
  const r = await fetch(apiUrl("/api/scroll"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session: target, dir, lines, fit: fitWidthEl.checked ? 1 : 0 }),
  });
  if (handleUnauthorized(r)) return;
  const d = await r.json().catch(() => null);
  if (d && d.capture) {
    applyCapturePayload(target, d.capture);
  } else if (!streamConnected) {
    refreshCapture(true);
  }
}

screenEl.addEventListener("touchstart", (e) => {
  if (e.touches && e.touches.length === 1) {
    touchStartY = e.touches[0].clientY;
  }
}, { passive: true });

screenEl.addEventListener("touchmove", (e) => {
  if (touchStartY === null || !e.touches || e.touches.length !== 1) return;
  const dy = e.touches[0].clientY - touchStartY;
  const scrollable = screenEl.scrollHeight > screenEl.clientHeight + 2;
  if (dy > 12 && scrollable && screenEl.scrollTop > 0 && followEl.checked) {
    followEl.checked = false;
  }
}, { passive: true });

screenEl.addEventListener("touchend", () => {
  touchStartY = null;
}, { passive: true });

screenEl.addEventListener("scroll", () => {
  const st = screenEl.scrollTop;
  const atBottom = st + screenEl.clientHeight >= screenEl.scrollHeight - 2;
  if (!isAutoScrolling && followEl.checked && st < lastScrollTop - 2 && !atBottom) {
    followEl.checked = false;
  } else if (!followEl.checked && atBottom) {
    followEl.checked = true;
  }
  lastScrollTop = st;
}, { passive: true });

screenEl.addEventListener("wheel", (e) => {
  if (!currentSession || Math.abs(e.deltaY) < 4) return;
  const atTop = screenEl.scrollTop <= 0;
  const atBottom = screenEl.scrollTop + screenEl.clientHeight >= screenEl.scrollHeight - 2;
  const goingUp = e.deltaY < 0;
  if (goingUp && !atTop) {
    followEl.checked = false;
    return;
  }
  if ((goingUp && atTop) || (!goingUp && atBottom)) {
    const now = Date.now();
    if (now - lastWheelScrollTs < 160) return;
    lastWheelScrollTs = now;
    e.preventDefault();
    scrollHistory(goingUp ? "up" : "down", 3);
  }
}, { passive: false });

function onSend(e) {
  e.preventDefault();
  if (!currentSession) return false;
  const text = msgEl.value;
  if (!text) return false;
  sendText(text, true);
  sendHistory = recordSendHistory(loadSendHistory(), text);
  saveSendHistory(sendHistory);
  if (!historyPanelEl.hidden) renderSendHistory();
  msgEl.value = "";
  drafts.set(currentSession, "");
  autoResize();
  return false;
}

const logoutBtn = document.getElementById("btn-logout");
logoutBtn.addEventListener("click", async () => {
  await fetch(apiUrl("/api/auth/logout"), { method: "POST" }).catch(() => {});
  if (confirm("是否同时清除本浏览器保存的登录密钥？")) {
    await clearSavedKeyLocal();
  }
  location.replace("/?manual=1");
});

fetch(apiUrl("/api/auth/status"))
  .then((r) => (r.ok ? r.json() : null))
  .then((d) => {
    if (d && d.key_auth) logoutBtn.style.display = "inline-flex";
  })
  .catch(() => {});

document.getElementById("btn-reload-page").addEventListener("click", () => location.reload());
document.getElementById("btn-open-sb").addEventListener("click", () => setDrawer(true));
document.getElementById("btn-close-sb").addEventListener("click", () => setDrawer(false));
document.getElementById("btn-refresh-sess").addEventListener("click", loadSessions);
backdrop.addEventListener("click", () => setDrawer(false));
sessFilterEl.addEventListener("input", renderSessions);
fitWidthEl.addEventListener("change", () => {
  try { localStorage.setItem(FIT_WIDTH_KEY, fitWidthEl.checked ? "1" : "0"); } catch (e) {}
  if (fitWidthEl.checked) syncWidth(true);
  else resetWidth();
  if (currentSession && !document.hidden) startStream();
});
msgEl.addEventListener("input", () => {
  if (currentSession) drafts.set(currentSession, msgEl.value);
  autoResize();
});
msgEl.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    onSend(e);
  }
});
historyBtn.addEventListener("click", () => {
  setHistoryOpen(historyPanelEl.hidden);
});
closeHistoryBtn.addEventListener("click", () => setHistoryOpen(false));
clearHistoryBtn.addEventListener("click", () => {
  if (!confirm("确定清空最近 20 条历史发送记录吗？")) return;
  sendHistory = [];
  saveSendHistory(sendHistory);
  renderSendHistory();
});
document.addEventListener("click", (e) => {
  if (historyPanelEl.hidden) return;
  if (historyPanelEl.contains(e.target) || historyBtn.contains(e.target)) return;
  setHistoryOpen(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !historyPanelEl.hidden) {
    e.preventDefault();
    setHistoryOpen(false);
  }
});

function scheduleResizeSync() {
  const w = screenEl.clientWidth;
  if (w === lastScreenWidth) return;
  lastScreenWidth = w;
  measureMetrics();
  if (resizeTimer) clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    resizeTimer = null;
    syncWidth(false);
  }, 200);
}

if (typeof ResizeObserver !== "undefined") {
  new ResizeObserver(scheduleResizeSync).observe(screenEl);
} else {
  window.addEventListener("resize", scheduleResizeSync);
}

function applyFontSize(size, sync = true) {
  const clamped = Math.max(FONT_MIN, Math.min(FONT_MAX, Math.round(size)));
  screenEl.style.fontSize = clamped + "px";
  try { localStorage.setItem(FONT_SIZE_KEY, String(clamped)); } catch (e) {}
  measureMetrics();
  if (sync && fitWidthEl.checked) {
    syncWidth(true);
  }
}

function stepFontSize(delta) {
  const cur = Math.round(parseFloat(getComputedStyle(screenEl).fontSize) || 13);
  applyFontSize(cur + delta, true);
}

try {
  const savedFont = parseInt(localStorage.getItem(FONT_SIZE_KEY) || "", 10);
  if (Number.isFinite(savedFont) && savedFont >= FONT_MIN && savedFont <= FONT_MAX) {
    screenEl.style.fontSize = savedFont + "px";
  }
} catch (e) {}

if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => {
    measureMetrics();
    syncWidth(false);
  });
}

function syncViewportHeight() {
  const h = window.visualViewport ? window.visualViewport.height : window.innerHeight;
  if (h > 0) {
    document.documentElement.style.setProperty("--app-h", Math.round(h) + "px");
  }
  if (window.scrollY || window.scrollX) {
    window.scrollTo(0, 0);
  }
  if (followEl.checked) {
    scrollScreenToBottom();
  }
}

syncViewportHeight();
window.addEventListener("resize", syncViewportHeight);
window.addEventListener("pageshow", () => {
  syncViewportHeight();
  setTimeout(syncViewportHeight, 150);
  if (currentSession && !document.hidden && fitWidthEl.checked) {
    armResumeSync();
  }
});
window.addEventListener("focus", () => {
  syncViewportHeight();
  if (currentSession && !document.hidden && fitWidthEl.checked && !lastSyncedCols.has(currentSession)) {
    armResumeSync();
  }
});
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", syncViewportHeight);
  window.visualViewport.addEventListener("scroll", syncViewportHeight);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopStream();
    return;
  }
  if (document.visibilityState === "visible") {
    syncViewportHeight();
    setTimeout(syncViewportHeight, 150);
    setTimeout(syncViewportHeight, 400);
    if (!currentSession) {
      loadSessions();
    } else {
      startStream();
      if (typeof EventSource === "undefined") {
        refreshCapture(true);
      }
      if (fitWidthEl.checked) armResumeSync();
    }
  }
});

loadSessions();
setInterval(() => refreshCapture(false), 500);
setInterval(loadSessions, 5000);
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 20
    _COMPRESSIBLE_PREFIXES = (
        "text/",
        "application/json",
        "application/javascript",
        "application/manifest+json",
        "image/svg+xml",
    )

    def _maybe_gzip(self, content_type: str, data: bytes) -> tuple[bytes, bool]:
        if len(data) < 512:
            return data, False
        if not content_type.startswith(self._COMPRESSIBLE_PREFIXES):
            return data, False
        ae = self.headers.get("Accept-Encoding", "").lower()
        if "gzip" not in ae:
            return data, False
        return gzip.compress(data, compresslevel=1), True

    def _cookie(self, name: str) -> str:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return ""
        morsel = c.get(name)
        return morsel.value if morsel else ""

    def _is_https(self) -> bool:
        proto = self.headers.get("X-Forwarded-Proto", "")
        return proto.split(",", 1)[0].strip().lower() == "https"

    def _set_session_cookie(self, sid: str, max_age: int) -> None:
        parts = [f"{SESSION_COOKIE}={sid}", "Path=/", "HttpOnly", "SameSite=Lax", f"Max-Age={max_age}"]
        if self._is_https():
            parts.append("Secure")
        self.send_header("Set-Cookie", "; ".join(parts))

    def _client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else "unknown"
        return resolve_client_ip(peer, self.headers.get("X-Forwarded-For", ""))

    def _authed(self):
        key_enabled, keys = load_pubkeys()
        if not TOKEN and not key_enabled:
            return True
        if TOKEN:
            q = parse_qs(urlparse(self.path).query)
            candidate = q.get("token", [""])[0] or self.headers.get("X-Token", "")
            if candidate and hmac.compare_digest(candidate.encode("utf-8"), TOKEN.encode("utf-8")):
                return True
        if key_enabled:
            active_fps = {fp for fp, _, _ in keys}
            if valid_session(self._cookie(SESSION_COOKIE), active_fps):
                return True
        return False

    def _raw(
        self,
        code: int,
        content_type: str,
        data: bytes,
        cache_control: str = "no-store",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        payload, zipped = self._maybe_gzip(content_type, data)
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", cache_control)
        if zipped:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _html(self, code: int, html: str) -> None:
        self._raw(code, "text/html; charset=utf-8", html.encode("utf-8"), cache_control="no-store")

    def _json(
        self,
        code,
        obj,
        cookie: tuple[str, int] | None = None,
        extra_headers: dict[str, str] | None = None,
    ):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        payload, zipped = self._maybe_gzip("application/json", body)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if zipped:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if cookie is not None:
            self._set_session_cookie(cookie[0], cookie[1])
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n) if n > 0 else b"{}"
            return json.loads(raw or b"{}")
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/manifest.webmanifest":
            return self._raw(200, "application/manifest+json; charset=utf-8", PWA_MANIFEST, cache_control="no-cache")
        if path == "/sw.js":
            return self._raw(
                200,
                "application/javascript; charset=utf-8",
                SW_JS,
                cache_control="no-cache",
                extra_headers={"Service-Worker-Allowed": "/"},
            )
        if path == "/icon.svg":
            return self._raw(200, "image/svg+xml", ICON_SVG, cache_control="public, max-age=86400")
        if path in ("/icon-192.png", "/favicon.ico"):
            return self._raw(200, "image/png", _render_icon_png(192), cache_control="public, max-age=86400")
        if path == "/icon-512.png":
            return self._raw(200, "image/png", _render_icon_png(512), cache_control="public, max-age=86400")
        if path == "/apple-touch-icon.png":
            return self._raw(200, "image/png", _render_icon_png(180), cache_control="public, max-age=86400")
        if path == "/api/auth/status":
            key_enabled, _ = load_pubkeys()
            return self._json(200, {
                "authenticated": self._authed(),
                "key_auth": key_enabled,
                "token_auth": bool(TOKEN),
            })
        if path == "/":
            if not self._authed():
                key_enabled, _ = load_pubkeys()
                if key_enabled:
                    return self._html(200, LOGIN_PAGE)
                return self._json(401, {"error": "unauthorized"})
            return self._html(200, PAGE)
        if not self._authed():
            return self._json(401, {"error": "unauthorized"})
        if path == "/api/sessions":
            default_name, sessions = resolve_session(None)
            self._json(200, {"sessions": sessions, "default_session": default_name or ""})
        elif path == "/api/capture":
            qs = parse_qs(parsed.query)
            requested = qs.get("session", [""])[0]
            client_hash = qs.get("hash", [""])[0]
            session = resolve_target_session(requested or None)
            if session is None:
                if requested:
                    return self._json(404, {"error": f"会话不存在: {requested}", "session": requested, "text": ""})
                return self._json(200, {"session": "", "text": "", "empty": True, "width": 0, "height": 0})
            if qs.get("fit", [""])[0] == "1":
                touch_session_adapted(session)
            status, payload, err = capture_pane_fast(session)
            if status == "missing":
                return self._json(404, {"error": err, "session": session, "text": ""})
            if status != "ok" or payload is None:
                return self._json(200, {"session": session, "text": err, "width": 0, "height": 0})
            if client_hash and client_hash == payload["hash"]:
                return self._json(
                    200,
                    {
                        "session": session,
                        "unchanged": True,
                        "hash": payload["hash"],
                        "width": payload["width"],
                        "height": payload["height"],
                        "seq": payload["seq"],
                    },
                )
            self._json(200, payload)
        elif path == "/api/stream":
            global ACTIVE_STREAMS
            qs = parse_qs(parsed.query)
            requested = qs.get("session", [""])[0]
            is_fit = qs.get("fit", [""])[0] == "1"
            session = resolve_target_session(requested or None)
            if session is None:
                return self._json(404, {"error": f"会话不存在: {requested}", "session": requested})
            with STREAM_LOCK:
                if ACTIVE_STREAMS >= MAX_SSE_CLIENTS:
                    return self._json(503, {"error": "too many streams"}, extra_headers={"Retry-After": "15"})
                ACTIVE_STREAMS += 1
            try:
                status, payload, err = capture_pane_fast(session)
                if status == "missing":
                    return self._json(404, {"error": err, "session": session})
                use_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower()
                zcomp = (
                    zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=16 + zlib.MAX_WBITS)
                    if use_gzip
                    else None
                )
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("X-Accel-Buffering", "no")
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Connection", "close")
                self.end_headers()

                def _write_sse(raw_bytes: bytes) -> None:
                    out = zcomp.compress(raw_bytes) + zcomp.flush(zlib.Z_SYNC_FLUSH) if zcomp is not None else raw_bytes
                    self.wfile.write(out)
                    self.wfile.flush()

                def _emit(event: str, obj: dict) -> None:
                    _write_sse(f"event: {event}\ndata: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8"))

                last_hash = ""
                last_w = -1
                last_h = -1
                last_err = ""
                last_err_ts = 0.0
                now = time.monotonic()
                last_change = now
                last_ping = now
                last_auth = now
                last_touch = now
                if status == "ok" and payload is not None:
                    last_hash = payload["hash"]
                    last_w = payload["width"]
                    last_h = payload["height"]
                    _emit("frame", payload)
                else:
                    last_err = err
                    last_err_ts = now
                    _emit("frame", {"session": session, "text": err, "width": 0, "height": 0, "seq": _next_capture_seq()})
                if is_fit:
                    touch_session_adapted(session)
                with STREAM_LOCK:
                    seen_bump = SESSION_BUMP.get(session, 0)

                while True:
                    wait_sec = STREAM_ACTIVE_POLL if (time.monotonic() - last_change) < STREAM_IDLE_AFTER else STREAM_IDLE_POLL
                    deadline = time.monotonic() + wait_sec
                    woken = False
                    with STREAM_COND:
                        while True:
                            cur_bump = SESSION_BUMP.get(session, 0)
                            if cur_bump != seen_bump:
                                seen_bump = cur_bump
                                woken = True
                                break
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                break
                            STREAM_COND.wait(timeout=rem)
                    now = time.monotonic()
                    if woken:
                        if ACTION_CAPTURE_DELAY > 0:
                            time.sleep(min(0.02, ACTION_CAPTURE_DELAY))
                        last_change = time.monotonic()
                    if now - last_auth >= STREAM_AUTH_RECHECK:
                        last_auth = now
                        if not self._authed():
                            _emit("unauthorized", {})
                            break
                    status, payload, err = capture_pane_fast(session, max_age=0.0 if woken else CAPTURE_CACHE_TTL)
                    if status == "missing":
                        _emit("gone", {"error": f"会话不存在: {session}", "session": session})
                        break
                    if status == "error":
                        if err != last_err or (now - last_err_ts) >= STREAM_ERROR_THROTTLE:
                            last_err = err
                            last_err_ts = now
                            last_hash = ""
                            last_ping = now
                            _emit(
                                "frame",
                                {"session": session, "text": err, "width": 0, "height": 0, "seq": _next_capture_seq()},
                            )
                            if is_fit and now - last_touch >= STREAM_TOUCH_INTERVAL:
                                last_touch = now
                                touch_session_adapted(session)
                            continue
                    elif status == "ok" and payload is not None:
                        if (payload["hash"], payload["width"], payload["height"]) != (last_hash, last_w, last_h):
                            last_err = ""
                            last_hash = payload["hash"]
                            last_w = payload["width"]
                            last_h = payload["height"]
                            last_change = now
                            last_ping = now
                            _emit("frame", payload)
                            if is_fit and now - last_touch >= STREAM_TOUCH_INTERVAL:
                                last_touch = now
                                touch_session_adapted(session)
                            continue
                    if now - last_ping >= STREAM_HEARTBEAT_INTERVAL:
                        last_ping = now
                        _write_sse(b": ping\n\n")
                        if is_fit and now - last_touch >= STREAM_TOUCH_INTERVAL:
                            last_touch = now
                            touch_session_adapted(session)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                pass
            finally:
                with STREAM_LOCK:
                    ACTIVE_STREAMS = max(0, ACTIVE_STREAMS - 1)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/auth/challenge":
            key_enabled, _ = load_pubkeys()
            if not key_enabled:
                return self._json(404, {"error": "key auth not enabled"})
            return self._json(200, {"challenge": create_challenge(), "expires_in": CHALLENGE_TTL})
        if path == "/api/auth/verify":
            key_enabled, _ = load_pubkeys()
            if not key_enabled:
                return self._json(404, {"error": "key auth not enabled"})
            client_ip = self._client_ip()
            if is_verify_rate_limited(client_ip):
                return self._json(429, {"error": "too many failed attempts, retry later"})
            data = self._read_json()
            if not isinstance(data, dict):
                return self._json(400, {"error": "invalid json"})
            challenge = data.get("challenge")
            signature = data.get("signature")
            if not isinstance(challenge, str) or not isinstance(signature, str):
                return self._json(400, {"error": "missing challenge or signature"})
            if not consume_challenge(challenge):
                record_verify_failure(client_ip)
                return self._json(401, {"error": "invalid or expired challenge"})
            try:
                status, info = verify_signature(challenge, signature)
            except VerifyBackendError as e:
                return self._json(503, {"error": str(e)})
            if status == "no_keys":
                return self._json(503, {"error": "no authorized key loaded"})
            if status != "ok" or info is None:
                record_verify_failure(client_ip)
                return self._json(401, {"error": "signature verification failed"})
            fp, key_id = info
            clear_verify_failures(client_ip)
            sid = create_session(fp, key_id)
            return self._json(200, {"ok": True, "key": key_id}, cookie=(sid, SESSION_TTL))
        if path == "/api/auth/logout":
            delete_session(self._cookie(SESSION_COOKIE))
            return self._json(200, {"ok": True}, cookie=("", 0))
        if not self._authed():
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json()
        if not isinstance(data, dict):
            return self._json(400, {"error": "invalid json"})
        if path == "/api/send":
            requested = data.get("session", "")
            session = resolve_target_session(requested or None)
            if session is None:
                return self._json(404, {"error": "session not found"})
            target = tmux_target(session)
            ok, err = exit_copy_mode_if_needed(target)
            if not ok:
                return self._json(500, {"error": err})
            text = data.get("text", "")
            if text:
                p = subprocess.run(
                    ["tmux", "send-keys", "-t", target, "-l", "--", text],
                    capture_output=True,
                    text=True,
                )
                if p.returncode != 0:
                    err = p.stderr.strip() or "tmux send-keys failed"
                    if _is_session_missing_error(err):
                        return self._json(404, {"error": "session not found"})
                    return self._json(500, {"error": err})
            if data.get("enter", True):
                p = subprocess.run(
                    ["tmux", "send-keys", "-t", target, "Enter"],
                    capture_output=True,
                    text=True,
                )
                if p.returncode != 0:
                    err = p.stderr.strip() or "tmux send-keys failed"
                    if _is_session_missing_error(err):
                        return self._json(404, {"error": "session not found"})
                    return self._json(500, {"error": err})
            if data.get("fit"):
                touch_session_adapted(session)
            resp = {"ok": True, "session": session}
            cap = _capture_after_action(session)
            if cap is not None:
                resp["capture"] = cap
            self._json(200, resp)
        elif path == "/api/key":
            requested = data.get("session", "")
            session = resolve_target_session(requested or None)
            if session is None:
                return self._json(404, {"error": "session not found"})
            key = data.get("key", "")
            if key in ALLOWED_KEYS:
                p = subprocess.run(
                    ["tmux", "send-keys", "-t", tmux_target(session), key],
                    capture_output=True,
                    text=True,
                )
                if p.returncode != 0:
                    err = p.stderr.strip() or "tmux send-keys failed"
                    if _is_session_missing_error(err):
                        return self._json(404, {"error": "session not found"})
                    return self._json(500, {"error": err})
                if data.get("fit"):
                    touch_session_adapted(session)
                resp = {"ok": True, "session": session}
                cap = _capture_after_action(session)
                if cap is not None:
                    resp["capture"] = cap
                return self._json(200, resp)
            self._json(400, {"error": "key not allowed"})
        elif path == "/api/scroll":
            requested = data.get("session", "")
            session = resolve_target_session(requested or None)
            if session is None:
                return self._json(404, {"error": "session not found"})
            direction = data.get("dir", "")
            if direction not in {"up", "down"}:
                return self._json(400, {"error": "invalid dir"})
            lines = data.get("lines", 6)
            if not (isinstance(lines, int) and not isinstance(lines, bool) and 1 <= lines <= 30):
                return self._json(400, {"error": "invalid lines"})
            ok, mode, err = scroll_pane(session, direction, lines)
            if not ok:
                if _is_session_missing_error(err):
                    return self._json(404, {"error": "session not found"})
                return self._json(500, {"error": err})
            if data.get("fit"):
                touch_session_adapted(session)
            resp = {"ok": True, "session": session, "dir": direction, "mode": mode}
            cap = _capture_after_action(session)
            if cap is not None:
                resp["capture"] = cap
            return self._json(200, resp)
        elif path == "/api/resize":
            requested = data.get("session", "")
            session = resolve_target_session(requested or None)
            if session is None:
                return self._json(404, {"error": "session not found"})
            target = tmux_target(session)
            reset = bool(data.get("reset"))
            if reset:
                p = subprocess.run(
                    ["tmux", "set-window-option", "-t", target, "-u", "window-size"],
                    capture_output=True,
                    text=True,
                )
                if p.returncode != 0:
                    err = p.stderr.strip() or "tmux reset size failed"
                    if _is_session_missing_error(err):
                        return self._json(404, {"error": "session not found"})
                    return self._json(500, {"error": err})
                clear_session_adapted(session)
            else:
                cols = data.get("cols")
                rows = data.get("rows")
                if not (isinstance(cols, int) and not isinstance(cols, bool) and 20 <= cols <= 400):
                    return self._json(400, {"error": "invalid cols or rows"})
                if rows is not None and not (isinstance(rows, int) and not isinstance(rows, bool) and 10 <= rows <= 200):
                    return self._json(400, {"error": "invalid cols or rows"})
                cmd = ["tmux", "resize-window", "-t", target, "-x", str(cols)]
                if rows is not None:
                    cmd.extend(["-y", str(rows)])
                p = subprocess.run(cmd, capture_output=True, text=True)
                if p.returncode != 0:
                    err = p.stderr.strip() or "tmux resize failed"
                    if _is_session_missing_error(err):
                        return self._json(404, {"error": "session not found"})
                    return self._json(500, {"error": err})
                mark_session_adapted(session)
            cap = _capture_after_action(session)
            if cap is not None:
                w, h = cap["width"], cap["height"]
            else:
                w, h = get_window_size(target)
            resp = {"ok": True, "session": session, "width": w, "height": h, "reset": reset}
            if cap is not None:
                resp["capture"] = cap
            self._json(200, resp)
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    _key_enabled, _loaded_keys = load_pubkeys()
    if "TMUX_CHAT_IDLE_RESET" in os.environ:
        print("config warning: TMUX_CHAT_IDLE_RESET is deprecated and ignored (fixed at 30s)", file=sys.stderr)
    threading.Thread(target=_idle_reset_loop, daemon=True).start()
    extra = f" (default session={DEFAULT_SESSION})" if DEFAULT_SESSION else ""
    print(f"tmux_chat listening on {HOST}:{PORT} git={GIT_HASH} auth_keys={len(_loaded_keys)} idle_reset={IDLE_RESET_SECONDS}s{extra}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
