"""Offline anti-ban regression checks (no network, no capture files needed).

Two capture sets are compared against the wire builders:

* legacy 2.136.4 UDP capture (flow 54977, key 567b...cdd7, mask 02134)
* fresh 2026-12-21 CRAFTLAND UDP/TCP capture
  (key 18e2...a7bf, mask 02431, non-reliable 0431)

Also checks the HTTP body identity fields against the selected profile,
mask/region helpers, AUTH TCP header layouts and the TCP heartbeat shape.

Run:  python3 offline_capture_check.py
"""
import inspect
import os
import sys
from unittest.mock import patch

sys.path.insert(0, ".")

import protocol as p
from constants import (
    DEFAULT_MASK, PING_FIRST_DELAY, PING_INTERVAL, PING_TICK_BASE,
    TCP_HEARTBEAT, AUTH447_HASH_HEX, AUTH447_BLOB_HEX, AUTH448_TOKEN_HEX,
)

KEY = bytes.fromhex("567b18ab616d9a25a51a895d768fcdd7")
MASK = "02134"

# Fresh CRAFTLAND capture 2026-12-21
FKEY = bytes.fromhex("18e26bc583a9661cf8407a747c0ca7bf")
FMASK = "02431"
F_ACC = 19509278264
F_MID = 2135032645473124352
F_ROOM_CODE = "3CD53102DB4B27F23D0FAE2844A39493Q984"
F_ROOM_NAME = "chinn7"

CHECKS = []


def check(name, got, want):
    ok = got == want
    CHECKS.append(ok)
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        print("   got :", got)
        print("   want:", want)


def body_of(pkt, key=KEY, mask=MASK):
    h = p.decode_header(pkt, key, mask)
    assert h, "decode_header failed"
    off = h["header_len"] + h.get("extra", 0)
    return pkt[off:off + h["length"]], h


def plain_of(pkt, key=KEY, mask=MASK):
    b, h = body_of(pkt, key, mask)
    return (p.strip_tea_pad(p.udp_dec(b, key)) if h["flags"] & 1 else b), h


# ══════════════════════════════════════════════════════════════════════
#  Legacy 2.136.4 capture vectors (flow 54977)
# ══════════════════════════════════════════════════════════════════════
b, h = body_of(p.pkt_hello("19468759899", "1234", KEY, MASK))
check("legacy HELLO body length", len(b), 48)
check("legacy HELLO first16", b[:16].hex(),
      "1ba927b60fc29a1458fb99a97d971b12")

b, h = body_of(p.pkt_ack(1, KEY, MASK, msg_key=0x66))
check("legacy ACK(1) body", b.hex(), "d88f8bb349627947790c5b52fe29f856")
b, h = body_of(p.pkt_ack(4, KEY, MASK, msg_key=0x66))
check("legacy ACK(4) body", b.hex(), "0826be793aa4b45fe43f5595947eb2b4")

CAP_MID = 2134641654471702528
CAP_3043 = "01c7d5a7c84880f0a68ce6a8f1cf1d"
b, h = body_of(p.pkt_auth3043(1, 19478997703, CAP_MID, KEY, MASK, 0, 0x61))
check("legacy AUTH-3043 #1 body length", len(b), 32)
check("legacy AUTH-3043 #1 plaintext",
      p.strip_tea_pad(p.udp_dec(b, KEY)).hex(), CAP_3043)
# Fresh capture has no 3-byte extra on #2; builders now default to none.
b, h = body_of(p.pkt_auth3043(2, 19478997703, CAP_MID, KEY, MASK, 1, 0x5E))
check("legacy AUTH-3043 #2 body length", len(b), 32)
check("AUTH-3043 #2 extra removed", (h["extra"], h["flags"]), (0, 1))

CAP_448_PREFIX = ("c7d5a7c84880f0a68ce6a8f1cf1d013580f0a68ce6a8f1cf1d"
                  "2000e907000001000102020101")
b, h = body_of(p.pkt_auth448(
    19478997703, CAP_MID, F_ROOM_CODE, F_ROOM_NAME,
    KEY, MASK, order_id=3, msg_key=0x60, uid="19478997703", region="IND"))
# Legacy capture 448 was 184B with an unknown 9-byte session token; only
# the verified prefix is asserted here.
check("legacy AUTH-448 verified prefix (plaintext)",
      p.strip_tea_pad(p.udp_dec(b, KEY))[:38].hex(), CAP_448_PREFIX)

for tick, want in ((516994, "82c71f000000"),
                  (519206, "a6d81f000000"),
                  (521422, "cee91f000000")):
    b, h = body_of(p.pkt_ping(tick, KEY, MASK, msg_key=0x69))
    check(f"legacy PING({tick}) body", b.hex(), want)

# ══════════════════════════════════════════════════════════════════════
#  Fresh CRAFTLAND capture vectors (2026-12-21)
# ══════════════════════════════════════════════════════════════════════
# HELLO: 33B content = 10000000 + "19509278264_3849" + 9 zeros + b5010005
hello = p.pkt_hello(str(F_ACC), "3849", FKEY, FMASK)
check("fresh HELLO raw", hello.hex(),
      "623519181828181919180720a6da3a059eda398b63dc6f318533e186c583e9640f"
      "79c2f8a973fe4d8d4d0a3a12252756c213cf5c4d66e41af248")
hc, hh = plain_of(hello, FKEY, FMASK)
check("fresh HELLO content", hc.hex(),
      "1000000031393530393237383236345f33383439000000000000000000b5010005")
check("fresh HELLO header", (hh["cmd"], hh["msg_key"], hh["flags"],
                            hh["sendOption"]), (1, 0x62, 1, 1))

# S HELLO echo content (mk 0x5f) - the wait condition is just cmd == 1
ECHO_HEX = ("5f631918183018191918c3ec8a331274c708288eebb16aa7ad77767c8b5de78a3f"
            "228895df3a3bce46cfafe4f6ab2f407071")
ec, _eh = plain_of(bytes.fromhex(ECHO_HEX), FKEY, FMASK)
check("fresh HELLO echo content",
      ec.hex(), "1000000031393530393237383236345f33383439000000000000000001")
check("fresh HELLO echo msg_key", bytes.fromhex(ECHO_HEX)[0], 0x5f)

# AUTH-3043 #1/#2: seq + varint(acc) + varint(match_id), no extra
a1 = p.pkt_auth3043(1, F_ACC, F_MID, FKEY, FMASK, 0, 0x5a)
a2 = p.pkt_auth3043(2, F_ACC, F_MID, FKEY, FMASK, 1, 0x5d)
check("fresh AUTH-3043 #1 raw", a1.hex(),
      "5a6b1a1818381819fb138890b689200c7f13f6b9059186fd16aadf170d5912211e"
      "bfbcd68ab88e219f59")
check("fresh AUTH-3043 #2 raw", a2.hex(),
      "5d151a1918381819fb138890b689200c7f13bf396276ff84bd720f0af5badb9a13"
      "d25d412988423c6415")
check("fresh AUTH-3043 #1 content", plain_of(a1, FKEY, FMASK)[0].hex(),
      "01b8ecdfd6488080a78a919ccad01d")
check("fresh AUTH-3043 #2 content", plain_of(a2, FKEY, FMASK)[0].hex(),
      "02b8ecdfd6488080a78a919ccad01d")
check("fresh AUTH-3043 headers",
      [(h["msg_key"], h["orderId"], h["flags"], h["extra"])
       for _b, h in (body_of(x, FKEY, FMASK) for x in (a1, a2))],
      [(0x5a, 0, 1, 0), (0x5d, 1, 1, 0)])

# AUTH-447: 008001 + 64-char hex + 439B opaque blob (506B content)
a447 = p.pkt_auth447(FKEY, FMASK, order_id=2, msg_key=0x61)
c447, h447 = plain_of(a447, FKEY, FMASK)
check("fresh AUTH-447 content length", len(c447), 506)
check("fresh AUTH-447 prefix", c447[:3].hex(), "008001")
check("fresh AUTH-447 hash ascii", c447[3:67].decode(), AUTH447_HASH_HEX)
check("fresh AUTH-447 blob", c447[67:].hex(), AUTH447_BLOB_HEX)
check("fresh AUTH-447 blob length", len(c447[67:]), 439)
check("fresh AUTH-447 header", (h447["cmd"], h447["msg_key"],
                                h447["orderId"], h447["flags"]),
      (447, 0x61, 2, 1))
check("fresh AUTH-447 raw length", len(a447), 530)

# AUTH-448: exact 169B content with the capture profile identity.
# The capture is 2.136.5 / build 2019118645 / IP 103.16.33.78 (server IP,
# likely NAT egress); token is the captured 8-byte session value.
with patch.object(p, "selected_profile",
                  return_value=({7: "2.136.5", 83: "2019118645"}, {}, {})):
    a448 = p.pkt_auth448(
        F_ACC, F_MID, F_ROOM_CODE, F_ROOM_NAME, FKEY, FMASK,
        order_id=3, msg_key=0x5c, uid=str(F_ACC), region="IND",
        token="9cc2aad3b8ddafdf", client_ip="103.16.33.78")
check("fresh AUTH-448 raw", a448.hex(),
      "5c121a1b18a01819d8190720a6da3a059eda24f117762fe202448be989a3bbf1a8"
      "6b34313f5216d056ed36146dc0151cbd0adcd65a2376ef03eb8a33aaf385b162dd"
      "341e37ee38d87de96810787586c331df9b0c3904cc7a3bfcaddd4ca3f9319ebafd"
      "29bd5f1afbc1350d12155874e8e32d3096e5db1e575b3c1b19cd33011f7706e280"
      "f096cabf4834b9f257d601f951d6380f77ccdb8ac482ea794ef1e617b2bc1d640f"
      "225cc2e6b8a78e7ccb957599c591ae7a6d74bba90ca461795807d982df")
c448, h448 = plain_of(a448, FKEY, FMASK)
check("fresh AUTH-448 content length", len(c448), 169)
check("fresh AUTH-448 header", (h448["cmd"], h448["msg_key"],
                                h448["orderId"], h448["flags"]),
      (448, 0x5c, 3, 1))

# Default identity still builds a valid 448 (token default) with no dev_hash
os.environ["MIDX_IDENTITY"] = "clean"
p.selected_profile.cache_clear() if hasattr(p.selected_profile, "cache_clear") else None
d448 = p._build_auth448(19478997703, CAP_MID, F_ROOM_CODE, F_ROOM_NAME,
                       uid_for_antiban="19478997703", region="IND")
check("default AUTH-448 token embedded",
      bytes.fromhex(AUTH448_TOKEN_HEX) in d448, True)
check("default AUTH-448 no dev_hash",
      str(p.selected_profile("login")[0].get(57)).encode() in d448, False)
check("default AUTH-448 tail order",
      d448[d448.find(bytes.fromhex(AUTH448_TOKEN_HEX)) + 8:
           d448.find(bytes.fromhex(AUTH448_TOKEN_HEX)) + 11].hex(),
      "110200")
# env override for the session token
os.environ["MIDX_AUTH448_TOKEN"] = "9cc2aad3b8ddafdf"
with patch.object(p, "selected_profile",
                  return_value=({7: "2.136.5", 83: "2019118645"}, {}, {})):
    e448 = p._build_auth448(F_ACC, F_MID, F_ROOM_CODE, F_ROOM_NAME,
                            uid_for_antiban=str(F_ACC), region="IND",
                            client_ip="103.16.33.78")
check("AUTH-448 env token override",
      bytes.fromhex("9cc2aad3b8ddafdf") in e448, True)
del os.environ["MIDX_AUTH448_TOKEN"]

# Fresh ping (tick 638220, mk 0x6b)
ping = p.pkt_ping(638220, FKEY, FMASK, msg_key=0x6b)
check("fresh PING raw", ping.hex(), "6b04181e18181b188cfa26000000")
check("fresh PING body", body_of(ping, FKEY, FMASK)[0].hex(), "8cfa26000000")

# Fresh ACK(1) on non-reliable mask 0431
ack1 = p.pkt_ack(1, FKEY, FMASK, msg_key=0x6d)
check("fresh ACK(1) raw", ack1.hex(),
      "6d0e180818191a1845036f0bdf44c04a81ca9b441701e00e")
check("fresh ACK(1) mask", body_of(ack1, FKEY, FMASK)[1]["mask"], "0431")

# Non-reliable header flags 0x10 / 0x14 (fresh server/client traffic)
for name, raw, want in (
        ("fresh NR 20000 flags16",
         "64681811180838564002e97a3362351888",
         ("0431", 20000, 16, 0)),
        ("fresh NR 20001 flags16",
         "6535182a180839564202e97a9f1a5f44cd0f594c8226dbb05751f2384ae1c4ce"
         "647eed94d686235e80b4ae2aa8ff1f616381566e8bc8af4ad9d6",
         ("0431", 20001, 16, 0)),
        ("fresh NR 20001 flags20",
         "6a271829180c39564618184702e97ae418a5307dedafee8af6504a1bf5c8b05472"
         "10c0f51b5d7e3ff6aebc4da2641ea703569370f5985e8d7ebd668f",
         ("0431", 20001, 20, 3))):
    h = p.decode_header(bytes.fromhex(raw), FKEY, FMASK)
    check(name, (h["mask"], h["cmd"], h["flags"], h["extra"]), want)
    check(name + " crc", h["crc_ok"], True)

# ══════════════════════════════════════════════════════════════════════
#  Mask handling
# ══════════════════════════════════════════════════════════════════════
check("DEFAULT_MASK", DEFAULT_MASK, "02431")
check("non-reliable mask", p.non_reliable(DEFAULT_MASK), "0431")
check("_resolve_mask fresh", p._resolve_mask("02431"), "02431")
check("_resolve_mask legacy", p._resolve_mask("02134"), "02134")
check("_resolve_mask live 30214", p._resolve_mask("30214"), "30214")
check("_resolve_mask invalid", p._resolve_mask("99999"), DEFAULT_MASK)

# ══════════════════════════════════════════════════════════════════════
#  Fresh timing constants
# ══════════════════════════════════════════════════════════════════════
check("TCP_HEARTBEAT", TCP_HEARTBEAT, 8.0)
check("PING_FIRST_DELAY", PING_FIRST_DELAY, 0.737)
check("PING_INTERVAL", PING_INTERVAL, 1.017)
check("PING_TICK_BASE", PING_TICK_BASE, 636748)
src_hb = inspect.getsource(p.tcp_heartbeat)
check("TCP heartbeat sends bare 0214",
      ("\\x02\\x14" in src_hb) and ("tcp_frame" not in src_hb), True)

# ══════════════════════════════════════════════════════════════════════
#  TCP AUTH header layouts (26B main / 18B short)
# ══════════════════════════════════════════════════════════════════════
KTS = 1797866360
ACC = F_ACC
long_h = p.tcp_auth_header(ACC, "IND", KTS, b"", first_byte=0x91)
short_h = p.tcp_auth_header(ACC, "IND", KTS, b"", first_byte=0x8B,
                           short=True)
check("AUTH long header (26B)", long_h.hex(),
      "9114000000048ad7f6386b294378000000006b29437900000000")
check("AUTH short header (18B)", short_h.hex(),
      "8b14000000048ad7f6386b29437800000000")
check("AUTH default first byte", p.tcp_auth_header(ACC, "IND", KTS, b"")[0],
      0x81)
check("AUTH header lengths",
      (len(p.tcp_auth_header(ACC, "IND", KTS, bytes(16))),
       len(p.tcp_auth_header(ACC, "IND", KTS, bytes(16), short=True))),
      (42, 34))

# ══════════════════════════════════════════════════════════════════════
#  HTTP identity fields
# ══════════════════════════════════════════════════════════════════════
for mode in ("clean", "max"):
    os.environ["MIDX_IDENTITY"] = mode
    st, gl, gd = p.selected_profile("login")
    f = p.build_login_fields("Google|x", "TOKEN", "IND", "en", uid="19468759899")
    check(f"{mode} field7 = profile f7", f.get(7), st.get(7))
    check(f"{mode} field83 = profile f83", f.get(83), st.get(83))
    check(f"{mode} field57 = profile f57", f.get(57), st.get(57))
    check(f"{mode} field108 = login GGRE", f.get(108), gl)
    check(f"{mode} no unexpected MajorLogin keys",
          set(f) - (set(st) | {3, 19, 20, 21, 22, 26, 29, 76, 108}), set())
    g = p.build_login_fields_getlogin("Google|x", "JWT", "IND", "en",
                                      uid="19468759899")
    check(f"{mode} GetLoginData f108 = data GGRE", g.get(108), gd)
    check(f"{mode} GetLoginData f85", g.get(85), 3)
    check(f"{mode} GetLoginData f99", g.get(99), "0")
    check(f"{mode} GetLoginData city", (g.get(90), g.get(91)),
          p.region_city("IND"))
    # non-IND flips f76 to the main-client engine value
    fb = p.build_login_fields("Google|x", "TOKEN", "BD", "bn", uid="19468759899")
    check(f"{mode} non-IND f76=2", fb.get(76), 2)

# ══════════════════════════════════════════════════════════════════════
#  Region routing
# ══════════════════════════════════════════════════════════════════════
check("IND client", p.region_urls("IND")["client"],
      "https://client.ind.freefiremobile.com/")
check("BR client (SAC group)", p.region_urls("BR")["client"],
      "https://client.us.freefiremobile.com/")
check("BD client", p.region_urls("BD")["client"],
      "https://clientbp.ppmainecoonghj.com/")
check("canonical IN->IND", p._canonical_login_region("IN"), "IND")
check("canonical USA->US", p._canonical_login_region("USA"), "US")
check("login key BR->SAC", p._login_region_key("BR"), "SAC")

# ══════════════════════════════════════════════════════════════════════
#  MATCH-START map code
# ══════════════════════════════════════════════════════════════════════
MAP = "83311DED24DD780D05E66217F10E3627Q554"
raw = p.build_match_start("#FREEFIRE" + MAP)
check("MATCH-START short id embedded", MAP.encode() in raw, True)
check("MATCH-START full form embedded", f"#FREEFIRE{MAP}/1".encode() in raw, True)
check("MATCH-START length", len(raw), 1463)

print()
print(f"{sum(CHECKS)}/{len(CHECKS)} checks passed")
sys.exit(0 if all(CHECKS) else 1)
