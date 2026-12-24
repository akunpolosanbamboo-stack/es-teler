"""Wire layer: crypto, protobuf, login chain, TCP framing, UDP framing."""

import asyncio, socket, struct, random, time
import base64, hashlib, hmac, ipaddress, json, uuid
from datetime import datetime

import requests, urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from constants import (
    AES_KEY, AES_IV, CLIENT_SECRET, APP_ID, OAUTH_URL, MAJOR_LOGIN_URL,
    GETLOGIN_HOST, CLIENT_VERSION, RELEASE_VERSION, REGION,
    GA_SV, UNITY_VERSION, GAME_VERSION_CODE,
    DEFAULT_MASK, UDP_DEVICE_ID, UDP_CLIENT_IP, UDP_DEVICE_HASH,
    FIELD_SIZES, FIELD_NAMES, PING_MSG_KEYS, 
    MATCH_START_HEX_STANDARD, MATCH_START_HEX_CRAFTLAND,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ═══════════════════════════════════════════════════════════════════════
#  Logging
# ═══════════════════════════════════════════════════════════════════════
def _ts(): return time.strftime("%H:%M:%S")
def hdr(t):  print(f"\n{'='*70}\n  {t}\n{'='*70}", flush=True)
def ok(m):   print(f"[{_ts()}] [+] {m}", flush=True)
def info(m): print(f"[{_ts()}] [i] {m}", flush=True)
def warn(m): print(f"[{_ts()}] [!] {m}", flush=True)
def err(m):  print(f"[{_ts()}] [-] {m}", flush=True)

# ═══════════════════════════════════════════════════════════════════════
#  MATCH-START builder (BR + Craftland, dynamic map code)
# ═══════════════════════════════════════════════════════════════════════
CRAFTLAND_DEFAULT_ID = "068B6C8B700BE9C165760D65AED88604Q465"
STANDARD_DEFAULT_CODE = "Q07D64"
# Public alias so main.py can inspect/verify map codes without touching privates.

def _parse_map_code(code: str):
    """Return (map_id, is_craftland) or (None, False) for empty.

    Accepts:
        ""                                            → default
        "Q07D64"            (6-char)                  → BR
        "B01013"            (6-char)                  → BR
        "068B6C8B…Q465"     (36-char hex)             → Craftland
        "FREEFIRE<36>"                                → Craftland
        "#FREEFIRE<36>"                               → Craftland
        "#FREEFIRE<36>/1"                             → Craftland
    """
    code = (code or "").strip()
    if not code:
        return None, False

    if code.startswith("#"):
        code = code[1:]

    up = code.upper()
    if up.startswith("FREEFIRE"):
        map_id = code[len("FREEFIRE"):]
        if "/" in map_id:
            map_id = map_id.split("/", 1)[0]
        return map_id, True

    if len(code) == 36:
        return code, True

    if len(code) == 6:
        return code, False

    raise ValueError(
        f"unrecognised map code: {code!r} "
        f"(expected 6-char BR, 36-char hex, or #FREEFIRE…)"
    )

# Public alias so main.py can inspect/verify map codes without touching privates.
parse_map_code = _parse_map_code
def build_match_start(map_code: str = "") -> bytes:
    """Build the MATCH-START plaintext for the given map code.

    Returns the exact plaintext bytes to feed to `tcp_frame(MATCH_OPCODE, ...)`.
    Raises ValueError on an unrecognised map code.
    """
    map_id, is_craftland = _parse_map_code(map_code)

    if map_id is None:
        # No override → default BR template (Q07D64)
        return bytes.fromhex(MATCH_START_HEX_STANDARD)

    if is_craftland:
        if len(map_id) != 36:
            raise ValueError(
                f"Craftland map ID must be 36 chars, got {len(map_id)}: {map_id!r}"
            )
        template = MATCH_START_HEX_CRAFTLAND
        # 1. Replace the short 36-char ID
        old_short_hex = CRAFTLAND_DEFAULT_ID.encode().hex()
        new_short_hex = map_id.encode().hex()
        template = template.replace(old_short_hex, new_short_hex)
        # 2. Replace the full form "#FREEFIRE<id>/1"
        old_full_hex = f"#FREEFIRE{CRAFTLAND_DEFAULT_ID}/1".encode().hex()
        new_full_hex = f"#FREEFIRE{map_id}/1".encode().hex()
        template = template.replace(old_full_hex, new_full_hex)
        return bytes.fromhex(template)

    # Standard BR map
    if len(map_id) != 6:
        raise ValueError(
            f"BR map code must be 6 chars, got {len(map_id)}: {map_id!r}"
        )
    template = MATCH_START_HEX_STANDARD
    template = template.replace(
        STANDARD_DEFAULT_CODE.encode().hex(),
        map_id.encode().hex(),
    )
    return bytes.fromhex(template)


# ═══════════════════════════════════════════════════════════════════════
#  AES
# ═══════════════════════════════════════════════════════════════════════
def aes_enc(data, key=AES_KEY, iv=AES_IV):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))

def aes_dec(data, key=AES_KEY, iv=AES_IV):
    if not data or len(data) % 16: return None
    try:
        try: return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
        except ValueError: return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    except Exception:
        return None

# ═══════════════════════════════════════════════════════════════════════
#  CRC7
# ═══════════════════════════════════════════════════════════════════════
_CRC7_TABLE = bytes([
    0,9,18,27,36,45,54,63,72,65,90,83,108,101,126,119,25,16,11,2,61,52,47,38,
    81,88,67,74,117,124,103,110,50,59,32,41,22,31,4,13,122,115,104,97,94,87,
    76,69,43,34,57,48,15,6,29,20,99,106,113,120,71,78,85,92,100,109,118,127,
    64,73,82,91,44,37,62,55,8,1,26,19,125,116,111,102,89,80,75,66,53,60,39,
    46,17,24,3,10,86,95,68,77,114,123,96,105,30,23,12,5,58,51,40,33,79,70,
    93,84,107,98,121,112,7,14,21,28,35,42,49,56,65,72,83,90,101,108,119,126,
    9,0,27,18,45,36,63,54,88,81,74,67,124,117,110,103,16,25,2,11,52,61,38,
    47,115,122,97,104,87,94,69,76,59,50,41,32,31,22,13,4,106,99,120,113,78,
    71,92,85,34,43,48,57,6,15,20,29,37,44,55,62,1,8,19,26,109,100,127,118,
    73,64,91,82,60,53,46,39,24,17,10,3,116,125,102,111,80,89,66,75,23,30,5,
    12,51,58,33,40,95,86,77,68,123,114,105,96,14,7,28,21,42,35,56,49,70,79,
    84,93,98,107,112,121,
])

def crc7(buf, c=0):
    c &= 0x7F
    for b in buf:
        c = _CRC7_TABLE[((2 * c) ^ b) & 0xFF] & 0x7F
    return c

# ═══════════════════════════════════════════════════════════════════════
#  TEA
# ═══════════════════════════════════════════════════════════════════════
_M, _DELTA, _ROUNDS = 0xFFFFFFFF, 0x9E3779B9, 16

def _tea_enc(v0, v1, k):
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M
        v0 = (v0 + ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        v1 = (v1 + ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
    return v0, v1

def _tea_dec(v0, v1, k):
    s = (_DELTA * _ROUNDS) & _M
    for _ in range(_ROUNDS):
        v1 = (v1 - ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
        v0 = (v0 - ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        s = (s - _DELTA) & _M
    return v0, v1

def _udp_pad(c):
    p = (8 - (len(c) + 10) % 8) % 8
    return bytes([p]) + bytes(p + 2) + c + bytes(7)

def udp_enc(content, key):
    padded = _udp_pad(content)
    k = struct.unpack("<4I", key)
    out = bytearray(len(padded))
    pc = pi = bytes(8)
    for i in range(0, len(padded), 8):
        d = bytes(a ^ b for a, b in zip(padded[i:i+8], pc))
        x = struct.pack("<2I", *_tea_enc(*struct.unpack("<2I", d), k))
        c = bytes(a ^ b for a, b in zip(x, pi))
        out[i:i+8] = c
        pc, pi = c, d
    return bytes(out)

def udp_dec(body, key):
    if not body or len(body) % 8: return b""
    k = struct.unpack("<4I", key)
    out = bytearray(len(body))
    pc = pi = bytes(8)
    for i in range(0, len(body), 8):
        x = bytes(a ^ b for a, b in zip(body[i:i+8], pi))
        d = struct.pack("<2I", *_tea_dec(*struct.unpack("<2I", x), k))
        out[i:i+8] = bytes(a ^ b for a, b in zip(d, pc))
        pc, pi = body[i:i+8], d
    return bytes(out)

def strip_tea_pad(pl):
    if len(pl) < 10: return pl
    p = pl[0]
    start = p + 3
    end = len(pl) - 7
    if start >= end: return b""
    return pl[start:end]

# ═══════════════════════════════════════════════════════════════════════
#  Protobuf
# ═══════════════════════════════════════════════════════════════════════
def _wv(v):
    if v < 0: v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F; v >>= 7
        if v: b |= 0x80
        out.append(b)
        if not v: break
    return bytes(out)

def _fv(n, v): return _wv((n << 3) | 0) + _wv(int(v))
def _fs(n, s):
    b = s.encode() if isinstance(s, str) else bytes(s)
    return _wv((n << 3) | 2) + _wv(len(b)) + b
def _fb(n, b): return _wv((n << 3) | 2) + _wv(len(b)) + bytes(b)

def _serialize(d):
    out = bytearray()
    for k, v in d.items():
        if   isinstance(v, bool):               out += _fv(k, 1 if v else 0)
        elif isinstance(v, int):                out += _fv(k, v)
        elif isinstance(v, str):                out += _fs(k, v)
        elif isinstance(v, (bytes, bytearray)): out += _fb(k, v)
    return bytes(out)

def _rv(buf, off):
    r, s = 0, 0
    while True:
        b = buf[off]; off += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80): return r, off
        s += 7

def _dec_len(raw, depth):
    if raw and all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        try: return raw.decode("utf-8")
        except Exception: pass
    if depth < 6 and len(raw) >= 2:
        try:
            sub, used = _parse(raw, depth + 1)
            if used == len(raw) and sub: return sub
        except Exception: pass
    try: return raw.decode("utf-8")
    except Exception: return raw

def _parse(buf, depth=0):
    out, off = {}, 0
    while off < len(buf):
        try: tag, off = _rv(buf, off)
        except Exception: break
        f, w = tag >> 3, tag & 7
        if f == 0: break
        try:
            if   w == 0: v, off = _rv(buf, off)
            elif w == 1: v = buf[off:off+8]; off += 8
            elif w == 2:
                ln, off = _rv(buf, off)
                chunk = buf[off:off+ln]; off += ln
                v = _dec_len(chunk, depth)
            elif w == 5: v = buf[off:off+4]; off += 4
            else: break
        except Exception: break
        if f in out:
            if isinstance(out[f], list): out[f].append(v)
            else: out[f] = [out[f], v]
        else: out[f] = v
    return out, off

def parse_proto(b):
    try: return _parse(b, 0)[0]
    except Exception: return {}

def _first(d, k, dflt=None):
    v = d.get(k, dflt)
    if isinstance(v, list): v = v[0] if v else dflt
    return v

def to_int(v, dflt=0):
    if isinstance(v, int): return v
    if isinstance(v, (bytes, bytearray)):
        try: return int(v.decode("ascii", "ignore"))
        except Exception: return dflt
    try: return int(v)
    except Exception: return dflt

def to_str(v, dflt=""):
    if isinstance(v, (bytes, bytearray)):
        try: return v.decode("utf-8", "ignore")
        except Exception: return dflt
    return v if isinstance(v, str) else str(v)

# ═══════════════════════════════════════════════════════════════════════
#  UDP framing
# ═══════════════════════════════════════════════════════════════════════
def non_reliable(mask):
    return "".join(c for c in mask if c != "2")

def build_pkt(cmd, content, key, mask, *, reliable=True, order_id=0,
              send_option=1, flags=1, msg_key=None, extra=b""):
    k0 = key[0]
    if extra: flags |= 4
    layout = [int(c) for c in (mask if reliable else non_reliable(mask))]
    body = udp_enc(content, key) if flags & 1 else content
    values = {0: send_option, 1: cmd, 2: order_id, 3: flags, 4: len(body)}
    head = b""
    for c in layout:
        v, n = values[c], FIELD_SIZES[c]
        head += (bytes([(v ^ k0) & 0xFF]) if n == 1
                 else struct.pack("<H", (v ^ ((k0 << 8) | k0)) & 0xFFFF))
    rest = head + bytes(b ^ k0 for b in extra) + body
    mk = msg_key if msg_key is not None else 90 + random.randrange(20)
    return bytes([mk, crc7(rest)]) + rest

def decode_header(pkt, key, mask):
    if len(pkt) < 8: return None
    k0 = key[0]
    v80 = ((k0 << 8) | k0) & 0xFFFF
    crc_ok = (pkt[1] & 0x7F) == crc7(pkt[2:])
    for m in (mask, non_reliable(mask)):
        off, f, valid = 2, {}, True
        for ch in m:
            c = int(ch); n = FIELD_SIZES[c]
            if off + n > len(pkt): valid = False; break
            if n == 1: f[FIELD_NAMES[c]] = pkt[off] ^ k0
            else: f[FIELD_NAMES[c]] = ((pkt[off] | (pkt[off+1] << 8)) ^ v80) & 0xFFFF
            off += n
        if not valid: continue
        if f["flags"] > 7 or f["sendOption"] > 7: continue
        extra = 3 if f["flags"] & 4 else 0
        if f["length"] != len(pkt) - off - extra: continue
        return {"mask": m, "header_len": off, "extra": extra,
                "crc_ok": crc_ok, "msg_key": pkt[0], "orderId": None, **f}
    return None

# ═══════════════════════════════════════════════════════════════════════
#  UDP packet builders
# ═══════════════════════════════════════════════════════════════════════
def pkt_hello(player_id, suffix, key, mask):
    data = f"{player_id}_{suffix}".encode()
    data = data.ljust(16, b"\x00")[:16]
    body = b"\x10\x00\x00\x00" + data + b"\x00" * 10
    return build_pkt(1, body, key, mask, reliable=True, order_id=0,
                     send_option=1, flags=1, msg_key=0x5E)

def pkt_ack(acked, key, mask, msg_key=0x68):
    body = struct.pack("<H", acked & 0xFFFF)
    return build_pkt(2, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=1, msg_key=msg_key)

def pkt_auth3043(seq, account_id, match_id, key, mask, order_id, msg_key):
    body = bytes([seq & 0xFF]) + _wv(account_id) + _wv(match_id)
    return build_pkt(3043, body, key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)

def _build_auth448(acc, mid, rc, rn):
    o = bytearray()
    o += _wv(acc) + _wv(mid)
    o += bytes([0x01, 0x35])
    o += _wv(mid)
    o += bytes.fromhex("1900e907000000000102020101")
    o += _wv((len(b"IN") << 1)) + b"IN"
    o += bytes.fromhex("0002030001000004")
    o += _wv((len(CLIENT_VERSION) << 1)) + CLIENT_VERSION.encode()
    o += _wv((len(UDP_DEVICE_ID) << 1)) + UDP_DEVICE_ID.encode()
    o += b"\x00" * 8
    o += _wv((len(rc) << 1)) + rc.encode()
    o += _wv((len(rn) << 1)) + rn.encode()
    o += bytes.fromhex(
        "000000000000000000000100000000000100000000000c00a0c5c7d7ebe598df110200")
    o += _wv((len(UDP_CLIENT_IP) << 1)) + UDP_CLIENT_IP.encode()
    o += _wv((len(UDP_DEVICE_HASH) << 1)) + UDP_DEVICE_HASH.encode()
    o += b"\x00"
    return bytes(o)

def pkt_auth448(acc, mid, rc, rn, key, mask, order_id=2, msg_key=0x60):
    body = _build_auth448(acc, mid, rc, rn)
    return build_pkt(448, body, key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)

def pkt_ping(tick, key, mask, msg_key=None):
    if msg_key is None: msg_key = random.choice(PING_MSG_KEYS)
    body = _wv(tick & 0xFFFFFFFF) + b"\x00\x00\x00"
    return build_pkt(3, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=0, msg_key=msg_key)

def pkt_idle(key, mask, msg_key=0x64):
    body = struct.pack("<I", int(time.time() * 1000) & 0xFFFFFFFF) + b"\x00" * 4
    return build_pkt(4, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=1, msg_key=msg_key)

# ═══════════════════════════════════════════════════════════════════════
#  cmd=176 parser
# ═══════════════════════════════════════════════════════════════════════
def parse_player_sync(plain):
    if not plain: return 0, 0, (0.0, 0.0, 0.0)
    def _pos_from_bytes(b):
        if isinstance(b, (bytes, bytearray)) and len(b) >= 12:
            return struct.unpack("<fff", b[:12])
        return None
    def _pos_from_nested(b):
        if not isinstance(b, (bytes, bytearray)): return None
        try:
            pn, _ = _parse(b, 0)
            def _f(v):
                if isinstance(v, list): v = v[0] if v else b""
                if isinstance(v, (bytes, bytearray)) and len(v) >= 4:
                    return struct.unpack("<f", v[:4])[0]
                return 0.0
            return (_f(pn.get(1)), _f(pn.get(2)), _f(pn.get(3)))
        except Exception:
            return None
    try:
        node, _ = _parse(plain, 0)
        if isinstance(node, dict) and node:
            def g(f):
                v = node.get(f)
                if isinstance(v, list): return v[0] if v else None
                return v
            eid, aid, pos_raw = g(1), g(2), g(3)
            if isinstance(eid, int) and 0 < eid < 100000:
                pos = (_pos_from_bytes(pos_raw) or _pos_from_nested(pos_raw)
                       or (0.0, 0.0, 0.0))
                return int(eid), int(aid if isinstance(aid, int) else 0), pos
    except Exception:
        pass
    if len(plain) >= 24:
        try:
            eid, aid, x, y, z, _st = struct.unpack("<IIfffI", plain[:24])
            if 0 < eid < 100000:
                return int(eid), int(aid), (x, y, z)
        except Exception:
            pass
    if len(plain) >= 8:
        try:
            eid, aid = struct.unpack("<II", plain[:8])
            if 0 < eid < 100000:
                return int(eid), int(aid), (0.0, 0.0, 0.0)
        except Exception:
            pass
    return 0, 0, (0.0, 0.0, 0.0)

# ═══════════════════════════════════════════════════════════════════════
#  Recursive UDP-server finder
# ═══════════════════════════════════════════════════════════════════════
import re
_IP_PORT_RE = re.compile(rb"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})")

def _valid_ip_port(host, port):
    try:
        parts = host.split(".")
        if len(parts) != 4: return False
        if not all(0 <= int(p) <= 255 for p in parts): return False
        n = int(port)
        if not (1 <= n <= 65535): return False
        if parts[0] in ("0", "127") and parts[3] == "1": return False
        return True
    except Exception:
        return False

def find_udp_server(tree, depth=0, _seen=None):
    if _seen is None: _seen = set()
    if id(tree) in _seen: return None
    _seen.add(id(tree))
    if depth > 10: return None
    if isinstance(tree, dict):
        for v in tree.values():
            if isinstance(v, str):
                h, s, p = v.partition(":")
                if s and _valid_ip_port(h, p): return v
            r = find_udp_server(v, depth + 1, _seen)
            if r: return r
    elif isinstance(tree, list):
        for item in tree:
            r = find_udp_server(item, depth + 1, _seen)
            if r: return r
    elif isinstance(tree, (bytes, bytearray)):
        m = _IP_PORT_RE.search(bytes(tree))
        if m:
            h = m.group(1).decode(); p = m.group(2).decode()
            if _valid_ip_port(h, p): return f"{h}:{p}"
        sub = parse_proto(bytes(tree))
        if sub: return find_udp_server(sub, depth + 1, _seen)
    return None

def _resolve_mask(raw):
    if raw and len(raw) >= 5:
        cand = raw[-5:]
        if sorted(cand) == list("01234"):
            info(f"mask resolved: {raw!r} → {cand!r}")
            return cand
    if raw: warn(f"mask {raw!r} invalid → {DEFAULT_MASK}")
    return DEFAULT_MASK

# ═══════════════════════════════════════════════════════════════════════
#  DNS
# ═══════════════════════════════════════════════════════════════════════
async def resolve_host(h):
    if not h: return h
    p = h.split(".")
    if len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p):
        return h
    try:
        inf = await asyncio.get_running_loop().getaddrinfo(h, None,
                                                          family=socket.AF_INET)
        if inf: return inf[0][4][0]
    except Exception: pass
    return h

# ═══════════════════════════════════════════════════════════════════════
#  Login chain — MIDX LoginKit (MajorLogin + GetLoginData, naya wala)
#  Source: MidxLogin.py v1.0 · verified live 2026-12-16
# ═══════════════════════════════════════════════════════════════════════
def _oauth(uid, pwd):
    r = requests.post(OAUTH_URL, headers={
        "User-Agent": "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;en;IN;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "close",
    }, data={
        "uid": uid, "password": pwd, "response_type": "token",
        "client_type": "2", "client_secret": CLIENT_SECRET, "client_id": APP_ID,
    }, timeout=20, verify=False)
    if r.status_code != 200:
        raise RuntimeError(f"OAuth HTTP {r.status_code}: {r.text[:200]}")
    j = r.json()
    oid, at = j.get("open_id"), j.get("access_token")
    if not oid or not at:
        raise RuntimeError(f"OAuth missing: {j}")
    return oid, at

# ─────────────────────────────────────────────────────────────────────
#  MIDX LoginKit — MajorLogin + GetLoginData (naya wala)
#  Source: MidxLogin.py v1.0 — verified live 2026-12-16 (OB56)
#  Host: loginbp.ppmainecoonghj.com (user config 17-Dec-2026 + capture SNI
#  dono confirm — real client isi host par MajorLogin karta hai).
#  Body key server-side ROTATE hoti hai → key-rotation fallback bhi hai.
# ─────────────────────────────────────────────────────────────────────

# Server URLs - every region (per the official region config)
REGIONS = {
    "IND": {"server_login_url": "https://loginbp.ppmainecoonghj.com",
            "client_url": "https://client.ind.freefiremobile.com"},
    "ME":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "VN":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "BD":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "PK":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "SG":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "BR":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://client.us.freefiremobile.com"},
    "NA":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://client.us.freefiremobile.com"},
    "ID":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "RU":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
    "TH":  {"server_login_url": "https://loginbp.ggpolarbear.com",
            "client_url": "https://clientbp.ggpolarbear.com"},
}

REGION_ALIAS = {
    "IN": "IND", "US": "NA", "USA": "NA", "AMERICA": "NA",
    "SGP": "SG", "MENA": "ME", "UAE": "ME", "EU": "ME", "EUROPE": "ME",
}

# Body cipher keys - key ROTATES server-side. Pehli entry live hai;
# HTTP 500 = wrong key → agli key automatically try hoti hai.
BODY_KEYS = [
    (b"&l87h*%W9j45j$ya", b"Jh7%$ga$yei*tap#"),    # LIVE since 2026-12-18
    (b"4>!?DMF*4U+:T$.4", b"tru1*eN!tIC.b}j~"),    # previous (rotated out 2026-12-18)
    (b"Yg&tc%DEuh6%Zc^8", b"6oyZDr22E3ychjM%"),    # retired 2026-12-16
]

# Guest connect API (token:grant for uid/password logins)
GRANT_APP_ID   = 100067
GRANT_API_KEY  = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GRANT_API_BASE = "https://100067.connect.garena.com"

# Region client-IP pools (X-Forwarded-For pinning + payload field 20)
REGION_IP_CIDRS = {
    "IND": ["1.6.0.0/15", "1.38.0.0/15", "14.96.0.0/15", "27.4.0.0/14",
            "27.56.0.0/13", "49.32.0.0/11", "106.51.0.0/16", "117.192.0.0/12",
            "182.64.0.0/11", "203.192.192.0/19", "219.64.0.0/12"],
    "BD": ["27.147.128.0/17", "37.111.192.0/19", "49.0.32.0/20",
           "59.152.96.0/20", "114.130.0.0/17", "115.127.0.0/17",
           "119.30.32.0/20", "123.49.0.0/18"],
    "ID": ["36.64.0.0/11", "101.255.0.0/16", "103.10.60.0/22",
           "114.120.0.0/13", "180.240.0.0/12", "202.134.0.0/16"],
    "TH": ["1.46.0.0/15", "27.55.0.0/16", "49.228.0.0/15", "101.108.0.0/15",
           "171.96.0.0/13", "203.150.0.0/16"],
    "VN": ["1.52.0.0/14", "14.160.0.0/11", "27.64.0.0/12", "113.160.0.0/12",
           "171.224.0.0/11", "203.113.128.0/18"],
    "PK": ["39.32.0.0/11", "111.68.96.0/19", "182.176.0.0/12",
           "203.81.192.0/19", "119.73.0.0/16"],
    "ME": ["2.88.0.0/13", "5.100.0.0/14", "31.166.0.0/15", "37.104.0.0/13",
           "94.200.0.0/13", "176.28.0.0/15"],
    "BR": ["177.0.0.0/13", "186.192.0.0/12", "189.0.0.0/11",
           "200.96.0.0/12", "201.0.0.0/12", "177.128.0.0/12"],
    "RU": ["2.92.0.0/14", "5.136.0.0/13", "31.128.0.0/12", "46.0.0.0/12",
           "77.88.0.0/15", "95.108.0.0/14"],
    "NA": ["3.0.0.0/9", "8.0.0.0/12", "12.0.0.0/10", "24.0.0.0/10",
           "67.0.0.0/10", "72.0.0.0/11", "98.0.0.0/10"],
    "SG": ["116.12.0.0/14", "118.189.0.0/16", "119.56.0.0/16",
           "165.21.0.0/16", "175.156.0.0/14", "182.55.0.0/16",
           "183.90.0.0/16", "202.156.0.0/16", "203.116.0.0/14",
           "210.184.0.0/13"],
}

# Real-client device profile - byte-exact vs the OB56 captures (work/rbc)
REAL_CLIENT_PROFILE = {
    8: 'Android OS 11 / API-30 (RP1A.200720.012/P7UH_JDC)', 9: 'Handheld',
    12: 1080, 13: 2400, 14: '409', 15: 'ARM64 FP ASIMD AES VMH | 3052 | 10',
    16: 4086, 17: 'Adreno (TM) 730', 18: 'OpenGL ES 3.2 v1.r42p1',
    24: 'Handheld', 25: 'Poco M2102J20SG', 57: '1ac4b80ecf0478a44203bf8fac6120f5',
    60: 84552, 61: 72757, 62: 4425, 63: 2992, 64: 72757, 65: 84552,
    66: 72757, 67: 84552, 73: 2,
    74: '/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64',
    76: 2,
    77: '8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk',
    78: 2, 79: 2, 81: '64', 85: 3, 86: 'OpenGLES3', 87: 8191, 88: 4,
    92: 8780, 93: 'android', 95: 111207, 97: 1,
    94: 'dTGvSqQioY7Spebge98lrZ5DcfRsOpJRMeN6AEY6epbS6YzRZ9mJbHYR',
    96: '{"cur_rate":[60,45,90],"support_etc2":true}',
    104: 12780, 105: 1,
    106: 'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066',
    107: '1.1686d744a88f55b9',
}


def device_identity(uid):
    """Per-account device identity — anti-linking.

    Pehle SAB accounts ek hi static profile bhejte the (same field 57
    signature, same install token, same field 94/107, aur GAID/device_id
    har login par naye) — server ke liye ye ek hi device par hazaar
    account + har baar device badalna = classic farm signal, isi se
    "Cheat" ban wave aati hai.

    Ab: har uid ke liye identity UNIQUE hai (accounts alag device dikhte
    hain) aur us account ke har login par STABLE (device nahi badalta).
    Hardware base (model/screen/GPU) capture wala hi rehta hai.
    """
    s = str(uid).strip()

    def h(salt, n):
        return hashlib.sha256(f"{salt}|{s}".encode()).hexdigest()[:n]

    tok = f"{h('inst8', 8)}-{h('inst12', 12)}"  # install token (8-12)
    gaid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"gaid.{s}"))
    dev_id = "02-" + str(uuid.uuid5(uuid.NAMESPACE_DNS, f"dev.{s}"))
    return {
        "_device_id": dev_id,
        19: f"Google|{gaid}",
        57: h("sig", 32),
        74: (f"/data/app/~~{tok}==/"
             f"com.garena.game.ffi-com74619==/lib/arm64"),
        77: (f"{h('apk', 32)}|/data/app/~~{tok}==/"
             f"com.garena.game.ffi-com98409==/base.apk"),
        94: h("tok56a", 28) + h("tok56b", 28),   # 56 alnum jaise real
        107: "1." + h("ver", 16),
    }


def norm_region(region):
    r = str(region or "IND").strip().upper()
    return REGION_ALIAS.get(r, r)


def region_urls(region):
    return REGIONS.get(norm_region(region), REGIONS["IND"])


def pick_client_ip(region, seed=None):
    """Region CIDR se client IP. seed diya to wo IP stable hoga (us
    account ke har login par wahi IP) — random har call par alag IP
    MajorLogin vs GetLoginData me mismatch tha."""
    cidrs = REGION_IP_CIDRS.get(norm_region(region)) or REGION_IP_CIDRS["IND"]
    rng = random.Random(seed) if seed is not None else random
    try:
        net = ipaddress.ip_network(rng.choice(cidrs), strict=False)
        total = 2 ** (32 - net.prefixlen)
        return str(net.network_address + rng.randint(1, max(total - 2, 1)))
    except Exception:
        return "1.6.0.1"


def mksdk_ua(region):
    lang = {"IND": "en", "BD": "en", "ID": "id", "TH": "th",
            "VN": "vi", "BR": "pt"}.get(norm_region(region), "en")
    return (f"GarenaMSDK/4.0.44(Poco M2102J20SG ;Android 12;{lang};"
            f"{norm_region(region)};app 1.132.21 2019121229;)")


# Real-client MajorLogin UA (capture unity_headers se byte-exact)
UNITY_UA = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"


def build_login_fields(open_id, access_token, region="IND", lang="en",
                       client_version="2.136.4", uid=None):
    """Real-client MajorLogin/GetLoginData body fields (byte-exact vs the
    OB56 captures — MidxLogin.py v1.0).

    uid diya to per-account unique+stable device identity lagti hai
    (device_identity()), warna purana static profile."""
    reg = norm_region(region)
    ip_seed = f"{uid}|{reg}" if uid is not None else None
    login_ip = pick_client_ip(reg, seed=ip_seed)
    f = dict(REAL_CLIENT_PROFILE)
    if uid is not None:
        f.update({k: v for k, v in device_identity(uid).items()
                  if isinstance(k, int)})
    f.update({
        3: str(datetime.now())[:-7], 4: 'free fire', 5: 4,
        7: str(client_version), 10: 'Vi India', 11: 'CarrierDataNetwork',
        20: login_ip, 21: lang,
        22: str(open_id), 23: '4', 26: reg, 29: str(access_token), 30: 1,
        41: 'Vi India', 42: 'CarrierDataNetwork', 83: '2019118645',
        88: 4, 99: '4', 100: '4',
    })
    if uid is not None:
        # GAID (19) device_identity se aata hai — yahan mat dobara badlo
        f[19] = device_identity(uid)[19]
    else:
        f[19] = f'Google|{uuid.uuid4()}'
    return f


def encrypt_body(proto_bytes, idx=0):
    """Encrypt with one of the rotating body keys (idx 0 = live key)."""
    k, iv = BODY_KEYS[idx % len(BODY_KEYS)]
    return AES.new(k, AES.MODE_CBC, iv).encrypt(pad(proto_bytes, 16))


def _headers(region, bearer, content_type="application/x-www-form-urlencoded",
             uid=None):
    # EXACT real-client headers (capture unity_headers + midx_orig):
    # GarenaMSDK UA ki jagah UnityPlayer, X-Forwarded-For/X-Real-IP/
    # Client-IP koi nahi, X-GA-SV = time.time() (real client jaisa).
    return {
        "User-Agent": UNITY_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {bearer}" if bearer else "Bearer ",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": content_type,
        "X-Unity-Version": UNITY_VERSION,
        "Connection": "Keep-Alive",
    }


def _proxies(proxy):
    if not proxy:
        return None
    p = proxy if "://" in proxy else "http://" + proxy
    return {"http": p, "https": p}


def _post_with_rotation(url, proto_bytes, headers, proxy=None, timeout=20):
    """POST with each body key in turn; HTTP 500 = wrong key → agli key.
    Koi aur status = real server answer (use hi return hota hai)."""
    last = None
    for idx in range(len(BODY_KEYS)):
        body = encrypt_body(proto_bytes, idx)
        r = requests.post(url, headers=headers, data=body,
                          proxies=_proxies(proxy), timeout=timeout, verify=False)
        if r.status_code != 500 or idx == len(BODY_KEYS) - 1:
            return r
        last = r
    return last


def _jwt_payload(jwt):
    try:
        return json.loads(base64.urlsafe_b64decode(jwt.split(".")[1] + "=="))
    except Exception:
        return {}


def pb_parse(buf):
    """Flat protobuf decode -> {field_num: value} (ints/str/bytes).
    (MidxLogin.py wala — nested-decode nahi, taaki raw session-key bytes
    kahin dict na ban jaayein.)"""
    out, i, n = {}, 0, len(buf)
    while i < n:
        key, shift = 0, 0
        while i < n:
            b = buf[i]; i += 1
            key |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, shift = 0, 0
            while i < n:
                b = buf[i]; i += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            out[num] = v
        elif wt == 2:
            ln, shift = 0, 0
            while i < n:
                b = buf[i]; i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            data = buf[i:i + ln]; i += ln
            try:
                out[num] = data.decode("utf-8")
            except Exception:
                out[num] = data
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            break
    return out


def _as_text(v):
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode("utf-8", "ignore")
        except Exception:
            return ""
    return v if isinstance(v, str) else ""


def _as_key16(v):
    """Response field 22/23 (session key/iv) ko 16-byte me badlo."""
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
    elif isinstance(v, str):
        b = None
        if len(v) == 32:
            try:
                b = bytes.fromhex(v)
            except ValueError:
                b = None
        if b is None:
            try:
                b = v.encode("utf-8")
            except Exception:
                b = b""
    else:
        b = b""
    return b if len(b) == 16 else b""


def grant(uid, password, device_id=None, region="IND", proxy=None):
    """Guest token:grant (uid/password → open_id/access_token).
    Naya JSON + HMAC-signature endpoint; fail ho to login() purana OAuth
    try karta hai."""
    device_id = device_id or device_identity(uid)["_device_id"]
    try:
        uid_val = int(str(uid).strip())
    except ValueError:
        uid_val = str(uid).strip()
    payload = json.dumps({
        "client_id": GRANT_APP_ID, "client_secret": GRANT_API_KEY,
        "client_type": 2, "device_id": device_id, "password": password,
        "response_type": "token", "uid": uid_val},
        separators=(",", ":"))
    sig = hmac.new(GRANT_API_KEY.encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    headers = {
        "Connection": "Keep-Alive", "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com", "User-Agent": mksdk_ua(region),
        "Authorization": f"Signature {sig}",
        # X-Forwarded-For hataya — capture note: spoofed XFF par register/
        # grant HTTP 400 "BR_IP_FORBIDDEN_REGISTER" aata hai.
    }
    r = requests.post(f"{GRANT_API_BASE}/api/v2/oauth/guest/token:grant",
                      headers=headers, data=payload,
                      proxies=_proxies(proxy), timeout=20, verify=False)
    if r.status_code != 200:
        raise RuntimeError(f"token:grant HTTP {r.status_code}: "
                           f"{(r.text or '')[:200]}")
    j = r.json()
    if j.get("code") != 0:
        raise RuntimeError(f"token:grant api_{j.get('code')}: "
                           f"{json.dumps(j)[:200]}")
    return j["data"]["open_id"], j["data"]["access_token"], device_id


def _extract_major(raw):
    """MajorLogin response → (jwt, key, iv, acc_id, kts).
    JWT response proto field 8 se hi padho (raw regex overshoot karke
    signature bigad deta hai jo GetLoginData 401 de deta hai)."""
    for off in (64, 0):
        if len(raw) <= off:
            continue
        chunk = raw[off:]
        resp = pb_parse(chunk)
        jwt = _as_text(resp.get(8))
        if not (isinstance(jwt, str) and jwt.startswith("eyJ")):
            m = re.search(rb"eyJ[A-Za-z0-9_\-.=]+", chunk)
            jwt = m.group().decode() if m else ""
            if jwt.count(".") == 2:
                h, p, s = jwt.split(".")
                try:
                    alg = json.loads(base64.urlsafe_b64decode(
                        h + "==")).get("alg", "")
                except Exception:
                    alg = ""
                # HS256 signature exactly 43 base64url chars hota hai
                if alg.upper().startswith("HS") and len(s) > 43:
                    jwt = f"{h}.{p}.{s[:43]}"
        if not (jwt.count(".") == 2 and len(jwt) > 100):
            continue
        key, iv = _as_key16(resp.get(22)), _as_key16(resp.get(23))
        if not key or not iv:
            continue
        pl = _jwt_payload(jwt)
        acc = to_int(pl.get("account_id"), 0) or to_int(resp.get(1), 0)
        if not acc:
            continue
        kts = to_int(resp.get(21), 0) or int(time.time())
        return jwt, key, iv, acc, kts
    raise RuntimeError("MajorLogin: JWT/session-key nahi mila response me")


def _major_login(open_id, at, region=REGION, lang="en", uid=None):
    """MajorLogin (naya host + real-client body + key rotation).

    Host fallback: config+capture wala loginbp.ppmainecoonghj.com pehle,
    fail ho to legacy loginbp.ggblueshark.com try hota hai.
    """
    reg = norm_region(region)
    fields = build_login_fields(open_id, at, reg, lang, uid=uid)
    primary = region_urls(reg)["server_login_url"].rstrip("/") + "/MajorLogin"
    alts = []
    legacy = "https://loginbp.ggblueshark.com/MajorLogin"
    if primary != legacy and reg == "IND":
        alts.append(legacy)
    last = None
    for url in [primary] + alts:
        hdrs = _headers(reg, at, "application/x-www-form-urlencoded", uid=uid)
        try:
            r = _post_with_rotation(url, _serialize(fields), hdrs, timeout=30)
        except Exception as e:
            last = f"MajorLogin {url}: {e}"
            continue
        if r.status_code != 200:
            last = (f"MajorLogin HTTP {r.status_code}: "
                    f"{(r.text or '')[:120]}")
            continue
        try:
            return _extract_major(r.content)
        except Exception as e:
            last = f"MajorLogin parse ({url}): {e}"
            continue
    raise RuntimeError(last or "MajorLogin failed")


def _get_login_data(jwt, open_id, at, region=REGION, lang="en", uid=None):
    """GetLoginData — client-profile call. Ek baar account par chalao warna
    id in-game UID search me nahi dikhegi."""
    reg = norm_region(region)
    fields = build_login_fields(open_id, at, reg, lang, uid=uid)
    url = region_urls(reg)["client_url"].rstrip("/") + "/GetLoginData"
    hdrs = _headers(reg, jwt, "application/x-www-form-urlencoded", uid=uid)
    r = _post_with_rotation(url, _serialize(fields), hdrs, timeout=20)
    if r.status_code != 200:
        raise RuntimeError(f"GetLoginData HTTP {r.status_code}: "
                           f"{(r.text or '')[:120]}")
    raw = r.content
    for off in (64, 0):
        if len(raw) <= off:
            continue
        resp = pb_parse(raw[off:])
        addrs = [a for a in (_as_text(resp.get(14)), _as_text(resp.get(16)))
                 if a]
        online = next((a for a in addrs if ":" in a), "")
        if not online:
            continue
        region_out = norm_region(_as_text(resp.get(3)) or reg)
        nickname = _as_text(resp.get(4))
        return {"online": online, "region": region_out,
                "nickname": nickname, "addrs": addrs}
    # last-ditch: ip:port response bytes me hi dhoond lo
    m = _IP_PORT_RE.search(raw)
    if m and _valid_ip_port(m.group(1).decode(), m.group(2).decode()):
        return {"online": m.group().decode(), "region": reg,
                "nickname": "", "addrs": []}
    raise RuntimeError("GetLoginData: online_ip_port nahi mila response me")


def login(uid, pwd, region=None):
    """uid/password → token:grant → MajorLogin → GetLoginData.

    Return shape same hai purane login jaisa: jwt, key, iv, acc_id, kts,
    host, port, region, nickname (+ open_id/access_token extras).
    """
    reg = norm_region(region or REGION)

    # 1) guest token:grant — naya wala, warna purana OAuth fallback
    try:
        oid, at, _dev = grant(uid, pwd, region=reg)
    except Exception as e1:
        try:
            oid, at = _oauth(uid, pwd)
            warn(f"token:grant fail → OAuth fallback chala ({e1})")
        except Exception as e2:
            raise RuntimeError(f"{e2} | grant: {e1}")

    # 2) MajorLogin (session key/iv + account_id)
    jwt, key, iv, acc, kts = _major_login(oid, at, reg, uid=uid)

    # 3) GetLoginData — TCP target (online ip:port) + region/nickname
    gld = _get_login_data(jwt, oid, at, reg, uid=uid)
    host, _, port = gld["online"].rpartition(":")
    try:
        port_i = int(port)
    except ValueError:
        raise RuntimeError(f"GetLoginData: online addr galat hai "
                           f"{gld['online']!r}")
    return {"jwt": jwt, "key": key, "iv": iv, "acc_id": acc, "kts": kts,
            "host": host, "port": port_i,
            "region": gld["region"], "nickname": gld["nickname"],
            "open_id": oid, "access_token": at}


def _workshop_headers(jwt):
    return {
        "Host": GETLOGIN_HOST,
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; A063 Build/TKQ1.221220.001)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}", "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
        "Accept-Encoding": "gzip",
    }


_WORKSHOP_AUTHOR_CACHE = {"ts": 0.0, "map": {}}


def _workshop_author_lookup(jwt, map36):
    """Latest/Recommendation lists scan karke map36 -> author_id (entry f2) nikalo.
    Lists cached rehte hain (10 min) taaki har like par heavy calls na hon."""
    now = time.time()
    cache = _WORKSHOP_AUTHOR_CACHE
    if now - cache["ts"] > 600 or not cache["map"]:
        found = {}
        for path in ("GetWorkshopLatestInfo", "GetWorkshopRecommendationInfo"):
            try:
                body = aes_enc(_serialize({}))
                r = requests.post(f"https://{GETLOGIN_HOST}/{path}", data=body,
                                  headers=_workshop_headers(jwt), timeout=30, verify=False)
                if r.status_code != 200:
                    continue
                root = parse_proto(r.content)
                entries = root.get(1)
                if isinstance(entries, dict):
                    entries = [entries]
                for e in entries or []:
                    if not isinstance(e, dict):
                        continue
                    ent = e.get(1) if isinstance(e.get(1), dict) else e
                    if isinstance(ent, dict) and ent.get(56) and ent.get(2):
                        found[str(ent[56])] = int(ent[2])
            except Exception:
                continue
        if found:
            cache["map"] = found
            cache["ts"] = now
    return cache["map"].get(str(map36))


def _workshop_search(jwt, code6):
    """SearchWorkshopCode se asal workshop code (6-char) ki entry nikalo.
    Entry fields (live-verified): f44=code, f53+... , f56=map36, f2=numeric author id."""
    try:
        body = aes_enc(_serialize({1: str(code6)}))
        r = requests.post(f"https://{GETLOGIN_HOST}/SearchWorkshopCode", data=body,
                          headers=_workshop_headers(jwt), timeout=30, verify=False)
        if r.status_code != 200:
            return None
        root = parse_proto(r.content)
        entries = root.get(2)
        if isinstance(entries, dict):
            entries = [entries]
        for e in entries or []:
            if isinstance(e, dict):
                ent = e.get(1) if isinstance(e.get(1), dict) else e
                if isinstance(ent, dict) and ent.get(56):
                    return ent
    except Exception:
        pass
    return None


def send_workshop_like(jwt, workshop_code):
    """POST https://client.ind.freefiremobile.com/SendWorkshopLike

    Working payload (live-verified HTTP 200): {1: bare36 map-id, 2: author_id}
    - 6-char code aaye to SearchWorkshopCode se (map36, author) niklega.
    - 36-char aaye to lists cache se author milega.
    Garena kabhi-kabhi 500 bhi deta hai — caller sirf log karta hai.
    """
    code = str(workshop_code or "").strip()
    if not code:
        raise RuntimeError("workshop code empty hai")
    bare = code
    if bare.upper().startswith("#FREEFIRE"):
        bare = bare[9:].split("/")[0].strip()
    elif bare.startswith("#"):
        bare = bare[1:].strip()
    author = None
    if len(bare) == 6:
        ent = _workshop_search(jwt, bare)
        if ent:
            bare = str(ent.get(56) or bare)
            if ent.get(2):
                author = int(ent[2])
    fields = {1: bare}
    if len(bare) == 36:
        if not author:
            try:
                author = _workshop_author_lookup(jwt, bare)
            except Exception:
                author = None
        if author:
            fields[2] = int(author)
    body = aes_enc(_serialize(fields))
    headers = _workshop_headers(jwt)
    headers["Content-Length"] = str(len(body))
    r = requests.post(f"https://{GETLOGIN_HOST}/SendWorkshopLike", data=body, headers=headers,
                      timeout=30, verify=False)
    if r.status_code != 200:
        import re as _re
        _hits = [h.decode() for h in _re.findall(rb"[\x20-\x7e]{6,}", r.content or b"")]
        _extra = (" · server: " + " | ".join(_hits[:3])) if _hits else ""
        raise RuntimeError(f"SendWorkshopLike HTTP {r.status_code} fields={sorted(fields.keys())}{_extra} (len={len(r.content)})")
    return {"status": r.status_code, "fields": sorted(parse_proto(r.content).keys())}


# ═══════════════════════════════════════════════════════════════════════
#  TCP framing
# ═══════════════════════════════════════════════════════════════════════
class FrameReader:
    def __init__(self, r):
        self.r = r; self.buf = b""
    async def _fill(self, n, t):
        if len(self.buf) >= n: return True
        end = time.time() + t
        while len(self.buf) < n:
            rem = end - time.time()
            if rem <= 0: return False
            try:
                ch = await asyncio.wait_for(self.r.read(65536), timeout=rem)
            except asyncio.TimeoutError:
                return False
            if not ch: return False
            self.buf += ch
        return True
    async def next_frame(self, timeout=1.5):
        if not await self._fill(5, timeout): return None
        op = self.buf[:2]
        ln = int.from_bytes(self.buf[2:5], "big")
        if ln <= 0 or ln > 200000:
            self.buf = self.buf[1:]; return None
        if not await self._fill(5 + ln, timeout): return None
        p = self.buf[5:5+ln]; self.buf = self.buf[5+ln:]
        return op, p

def region_byte(region):
    r = str(region).upper()
    return 0x19 if r == "BD" else 0x14 if r == "IND" else 0x15

def tcp_frame(opcode_hex, plain, key, iv):
    enc = aes_enc(plain, key, iv)
    return bytes.fromhex(opcode_hex) + len(enc).to_bytes(4, "big") + enc

# ═══════════════════════════════════════════════════════════════════════
#  TCP heartbeat
# ═══════════════════════════════════════════════════════════════════════
async def tcp_heartbeat(writer, stop, s, interval=1.0):
    hb = tcp_frame("0e14", bytes.fromhex("080f"), s["key"], s["iv"])
    while not stop.is_set():
        try:
            if writer.is_closing(): return
            writer.write(hb); await writer.drain()
        except Exception:
            return
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval); return
        except asyncio.TimeoutError: pass