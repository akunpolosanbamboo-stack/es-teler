"""Bulk FF launcher — each match stays alive (pinging + ACKing) for
MATCH_LIFETIME (600s) in the background, while the account starts more
matches in parallel.

Structure:
    GlobalState    — atomic 600-match cap
    phase1_build_match_start — build once, share across accounts
    phase2_send_and_wait     — login → TCP handshake → MATCH-START → UDP server
                               (closes TCP before returning; only UDP info kept)
    MatchSession             — owns a UDP socket, joins, then pings + ACKs
                               for MATCH_LIFETIME before self-terminating
    run_account              — drives the loop, tracks live sessions
"""

import asyncio
import json
import os
import secrets
import socket
import time

from constants import (
    MATCH_OPCODE, PRELOAD_HEX,
    CONNECT_TIMEOUT, PRELOAD_WAIT, MATCH_WAIT, TCP_HEARTBEAT,
    ENTITY_WAIT, PING_INTERVAL, IDLE_INTERVAL, ACK_FORCE_AFTER,
    DEFAULT_MASK, PING_TICK_BASE, PING_FIRST_DELAY, MATCH_LIFETIME,
    TCP_AUTH_WAIT, TCP_PRELOAD_DELAY, AUTH447_DELAY,
)

from protocol import (
    hdr, ok, info, warn, err, _ts,
    aes_enc,
    udp_dec, decode_header, strip_tea_pad, parse_player_sync,
    find_udp_server, _resolve_mask,
    login, tcp_frame, tcp_heartbeat, tcp_auth_header, FrameReader, region_byte,
    resolve_host,
    parse_proto, _first, to_int, to_str,
    _fv, _fb, _fs,
    pkt_hello, pkt_ack, pkt_auth3043, pkt_auth447, pkt_auth448,
    pkt_ping,
    build_match_start, parse_map_code, client_build_id,
)

# Packet-level hex dumps OFF by default (clean terminal). Enable with
# CRAFTLAND_PKT=1 (ya --packets) jab wire-level debug chahiye ho.
PKT_DEBUG = os.environ.get("CRAFTLAND_PKT", "") == "1"


# ═══════════════════════════════════════════════════════════════════════
#  Global 600-match cap
# ═══════════════════════════════════════════════════════════════════════

class GlobalState:
    def __init__(self, max_matches: int):
        self.max = max_matches
        self.joined = 0
        self.pending = 0
        self.attempts = 0
        self.lock = asyncio.Lock()
        self.stop = asyncio.Event()
        # Ek time pe login/phase-2 ki limit — 1000+ IDs ek saath login
        # karne par mass "login failed" aata tha, isse queue smooth chalti hai.
        self.login_sem = asyncio.Semaphore(5)  # ANTIBAN FIX 15->5
        # 2x MajorLogin failed par controller is ID ko delete mark karta
        # hai — run_account loop is set me UID dekh ke ruk jata hai.
        self.dead_uids = set()

    async def reserve(self) -> bool:
        async with self.lock:
            # max = ek time par game me kitne bots (concurrent slots).
            # Cumulative cap nahi hai — slot session end par free hota hai.
            if self.joined + self.pending >= self.max:
                return False
            self.pending += 1
            self.attempts += 1
            return True

    async def commit_join(self) -> bool:
        async with self.lock:
            self.pending -= 1
            if self.joined >= self.max:
                return False
            self.joined += 1
            return True

    async def release_join(self):
        async with self.lock:
            if self.joined > 0:
                self.joined -= 1

    async def release_attempt(self):
        async with self.lock:
            if self.pending > 0:
                self.pending -= 1

    def summary(self) -> str:
        return f"{self.joined}/{self.max} joined · {self.attempts} attempts"


# ═══════════════════════════════════════════════════════════════════════
#  Accounts loader
# ═══════════════════════════════════════════════════════════════════════

def load_accounts(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("accounts", [])
    if not isinstance(data, list):
        raise ValueError("accounts JSON must be a list or {'accounts': [...]}")
    # Ban/blacklist par delete hue accounts dobara load nahi honge.
    banned_set = set()
    try:
        _bp = os.path.join(os.path.dirname(os.path.abspath(path)), "banned_uids.json")
        if os.path.exists(_bp):
            with open(_bp, encoding="utf-8") as _bf:
                _bd = json.load(_bf)
            if isinstance(_bd, dict):
                _bd = _bd.get("banned_guest_uids", [])
            banned_set = set(str(x) for x in _bd)
    except Exception:
        banned_set = set()
    out = []
    seen_uids = set()
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            warn(f"entry {i} not an object, skipping")
            continue
        
        # --- FIXED: Added login_uid and game_uid as fallbacks ---
        uid = str(entry.get("uid") or entry.get("user") or entry.get("login_uid") or entry.get("game_uid") or "").strip()
        pwd = str(entry.get("password") or entry.get("pass") or "").strip()
        
        if not uid or not pwd:
            warn(f"entry {i} missing uid/password, skipping")
            continue
        if uid in seen_uids:
            warn(f"duplicate UID {uid} skipped (same UID already added)")
            continue
        if uid in banned_set:
            warn(f"SKIP BAN ACCOUNT {uid} (banned/blacklist pehle se delete hai)")
            continue
        seen_uids.add(uid)
        acc = {"uid": uid, "password": pwd}
        # Optional display metadata — login only uses uid/password.
        for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
            if entry.get(_k):
                acc[_k] = str(entry[_k]).strip()
        if not acc.get("ingame_uid") and acc.get("game_uid"):
            acc["ingame_uid"] = acc["game_uid"]
        elif not acc.get("ingame_uid") and acc.get("account_id"):
            acc["ingame_uid"] = acc["account_id"]
        if not acc.get("ingame_name") and acc.get("nickname"):
            acc["ingame_name"] = acc["nickname"]
        if entry.get("honour_score") is not None:
            try:
                acc["honour_score"] = int(entry["honour_score"])
            except Exception:
                pass
        out.append(acc)
    return out


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ① — MATCH-START plaintext (built once)
# ═══════════════════════════════════════════════════════════════════════

def phase1_build_match_start(map_code: str) -> bytes:
    hdr("PHASE ① — Build MATCH-START with your map code")
    try:
        map_id, is_craftland = parse_map_code(map_code)
    except ValueError as e:
        err(f"cannot parse map code: {e}")
        raise

    if map_id is None:
        info("no map code → default BR template (Q07D64)")
    else:
        kind = "CRAFTLAND" if is_craftland else "STANDARD BR"
        ok(f"map code: {map_id!r}  ({kind}, {len(map_id)} chars)")

    raw = build_match_start(map_code)
    info(f"MATCH-START built: {len(raw)} bytes")

    if map_id:
        if map_id.encode() not in raw:
            raise RuntimeError("map code not found in MATCH-START")
        ok(f"short form embedded ✓  ({map_id!r})")
        if is_craftland:
            full = f"#FREEFIRE{map_id}"
            if full.encode() in raw:
                ok(f"full form embedded ✓  ({full}/1)")
            else:
                raise RuntimeError("full form not found in MATCH-START")
    return raw


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ② — TCP: login → AUTH → MATCH-START → get UDP server
#             (TCP is closed before return; only UDP info kept)
# ═══════════════════════════════════════════════════════════════════════

async def phase2_send_and_wait(uid: str, pwd: str, raw_match_start: bytes,
                               region: str = None):
    try:
        from protocol import proxy_for
        _proxy = proxy_for(uid)
        s = await asyncio.to_thread(login, uid, pwd, region, _proxy)
    except Exception as e:
        _em = str(e).lower()
        if "transient" in _em or "http 500" in _em:
            warn(f"[{uid}] MAJOR_LOGIN_TRANSIENT server/session block: {str(e)[:120]}")
        elif "majorlogin" in _em or "invalid_request" in _em:
            # Marker line: controller iska per-UID count rakhta hai.
            # 3 baar bina success ke aaye to ID delete + future adds par SKIP.
            # (invalid_request = galat uid/password — ye bhi permanent dead hai)
            err(f"[{uid}] MAJOR_LOGIN_FAILED login failed: {e}")
        else:
            err(f"[{uid}] login failed: {e}")
        return None

    ok(f"account={s['acc_id']} nick={s['nickname']!r} region={s['region']}")
    info(f"TCP target: {s['host']}:{s['port']}")

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(s["host"], s["port"]),
            timeout=CONNECT_TIMEOUT,
        )
    except Exception as e:
        err(f"TCP connect failed: {e}")
        return None

    ok("TCP connected")
    fr = FrameReader(reader)
    stop = asyncio.Event()
    bt = None
    result = None

    try:
        # AUTH
        # AUTH — real-client format (fresh CRAFTLAND capture 2026-12-21):
        # 26B header: byte0(variable) region | acc_id(8) | kts(4) | 00000000
        # | kts+1(4) | len(4) | AES(jwt). kts+1 field zaroori hai.
        enc = aes_enc(s["jwt"].encode(), s["key"], s["iv"])
        kts = int(s["kts"])
        auth = tcp_auth_header(s["acc_id"], s["region"], kts, enc)
        writer.write(auth); await writer.drain()
        ok(f"AUTH sent ({len(auth)}B)")
        bt = asyncio.create_task(tcp_heartbeat(writer, stop, s, TCP_HEARTBEAT))

        t0 = time.time()
        while time.time() - t0 < TCP_AUTH_WAIT:
            f = await fr.next_frame(timeout=0.5)
            if f:
                if PKT_DEBUG:
                    info(f"RX {f[0].hex()} {len(f[1])}B body={f[1].hex()}")
                else:
                    info(f"RX {f[0].hex()} {len(f[1])}B")
            elif reader.at_eof():
                err("server closed after AUTH")
                return None

        # 1d14 (~0.65s after AUTH in fresh capture)
        c = (_fv(1, 6)
             + _fb(2, _fv(1, 3) + _fs(2, client_build_id()) + _fv(3, 2) + _fv(4, 1)))
        writer.write(tcp_frame("1d14", c, s["key"], s["iv"]))
        await writer.drain()
        ok("1d14 sent")
        await asyncio.sleep(TCP_PRELOAD_DELAY)

        # PRELOAD
        writer.write(tcp_frame(MATCH_OPCODE, bytes.fromhex(PRELOAD_HEX),
                               s["key"], s["iv"]))
        await writer.drain()
        ok(f"preload sent ({MATCH_OPCODE}/{PRELOAD_HEX})")

        pre_deadline = time.time() + PRELOAD_WAIT
        while time.time() < pre_deadline:
            f = await fr.next_frame(timeout=0.5)
            if not f:
                if reader.at_eof():
                    err("server closed during preload")
                    return None
                continue
            op, payload = f
            if op.hex() == "df00":
                continue
            if op.hex() != "0e00":
                continue
            tree = parse_proto(payload)
            f4 = _first(tree, 4)
            info(f"0e00 field4={f4} len={len(payload)}")
            if to_int(f4) == 32:
                ok("preload ack received")
                break

        # MATCH-START
        ok(f"sending MATCH-START ({len(raw_match_start)}B)")
        writer.write(tcp_frame(MATCH_OPCODE, raw_match_start, s["key"], s["iv"]))
        await writer.drain()
        ok("MATCH-START sent")

        info(f"waiting ≤{MATCH_WAIT}s for UDP server…")
        deadline = time.time() + MATCH_WAIT
        while time.time() < deadline:
            f = await fr.next_frame(timeout=1.0)
            if not f:
                if reader.at_eof():
                    err("server closed before match response")
                    break
                continue
            op, payload = f
            if op.hex() == "df00":
                continue
            if op.hex() != "0e00":
                continue

            tree = parse_proto(payload)
            f4 = _first(tree, 4)
            info(f"0e00 field4={f4} len={len(payload)}")

            if to_int(f4) == 16:
                inner = _first(tree, 5)
                if isinstance(inner, (bytes, bytearray)):
                    inner = parse_proto(bytes(inner))
                if isinstance(inner, dict):
                    udp = to_str(_first(inner, 2))
                    if udp and ":" in udp:
                        udp_key = to_str(_first(inner, 3))
                        match_id = to_int(_first(inner, 1))
                        room_code = to_str(_first(inner, 19))
                        room_name = to_str(_first(inner, 20))
                        mask = _resolve_mask(to_str(_first(inner, 42)))

                        ok(f"UDP server: {udp}")
                        ok(f"UDP key   : {udp_key}")
                        ok(f"mask      : {mask}")
                        ok(f"match_id  : {match_id}")
                        ok(f"room_code : {room_code!r}")

                        result = {
                            "udp_server": udp,
                            "udp_key": udp_key,
                            "mask": mask,
                            "match_id": match_id,
                            "account_id": int(s["acc_id"]),
                            "room_code": room_code,
                            "room_name": room_name,
                            "jwt": s["jwt"],
                            "login_uid": str(uid),
                            "region": s["region"],
                            "open_id": s.get("open_id"),
                            "access_token": s.get("access_token"),
                        }
                        return result

            udp = find_udp_server(tree)
            if udp:
                ok(f"UDP server (fallback): {udp}")
                result = {
                    "udp_server": udp, "udp_key": "", "mask": DEFAULT_MASK,
                    "match_id": 0, "account_id": int(s["acc_id"]),
                    "room_code": "", "room_name": "",
                    "jwt": s["jwt"], "login_uid": str(uid),
                    "region": s["region"], "open_id": s.get("open_id"),
                    "access_token": s.get("access_token"),
                }
                return result

        err("no UDP server received")
        return None

    finally:
        # Stop TCP heartbeat and close the TCP socket before returning.
        # UDP handling happens entirely inside MatchSession, so we don't
        # need the TCP connection after this point.
        if bt is not None and not bt.done():
            stop.set()
            try:
                await asyncio.wait_for(bt, timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                bt.cancel()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  MatchSession — one live match, pings for MATCH_LIFETIME in background
# ═══════════════════════════════════════════════════════════════════════

class MatchSession:
    """A single match. Owns its own UDP socket and packet loops.

    Lifecycle:
        start()                        → spawns run() as a background task
        await join_confirmed.wait()     → returns when join status is known
        session.joined                  → True/False
        session.entity_id               → entity id if joined, else None
        (run continues pinging + ACKing for `lifetime` seconds)
        is_done() / task.done()         → True once the match has finished
    """

    _counter = 0

    def __init__(self, tag: str, match: dict, lifetime: float):
        MatchSession._counter += 1
        self.uid = MatchSession._counter
        self.tag = tag
        self.match = match
        self.lifetime = lifetime

        self.join_confirmed = asyncio.Event()
        self.joined = False
        self.entity_id = None
        self.started_at = time.time()
        self.ended_at = None
        self.stop = asyncio.Event()
        self.task: asyncio.Task | None = None

        self.udp_server = match["udp_server"]
        self.match_id = match["match_id"]
        self.account_id = match["account_id"]

    # ── control ──
    def start(self):
        self.task = asyncio.create_task(
            self.run(), name=f"MatchSession-{self.uid}-{self.tag}"
        )
        return self.task

    def is_done(self) -> bool:
        return self.task is not None and self.task.done()

    def uptime(self) -> float:
        return time.time() - self.started_at

    async def stop_now(self):
        self.stop.set()
        if self.task and not self.task.done():
            try:
                await asyncio.wait_for(asyncio.shield(self.task), timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self.task.cancel()
                try:
                    await self.task
                except Exception:
                    pass

    # ── main coroutine ──
    async def run(self):
        match = self.match
        key_hex = match["udp_key"]
        mask = match["mask"] or DEFAULT_MASK
        account_id = match["account_id"]
        match_id = match["match_id"]
        room_code = match["room_code"]
        room_name = match["room_name"]

        try:
            key = bytes.fromhex(key_hex)
        except Exception:
            err(f"{self.tag} bad udp_key")
            self.join_confirmed.set()
            return
        if len(key) != 16:
            err(f"{self.tag} udp_key not 16B")
            self.join_confirmed.set()
            return

        if not (isinstance(mask, str) and len(mask) == 5
                and sorted(mask) == list("01234")):
            mask = DEFAULT_MASK

        try:
            host, port = self.udp_server.rsplit(":", 1)
            port = int(port)
        except Exception as e:
            err(f"{self.tag} invalid UDP server: {e}")
            self.join_confirmed.set()
            return

        ip = await resolve_host(host)
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.connect((ip, port))
        except OSError as e:
            err(f"{self.tag} UDP connect failed: {e}")
            sock.close()
            self.join_confirmed.set()
            return

        info(f"{self.tag} M#{self.uid} UDP → {self.udp_server} "
             f"(match_id={match_id})")

        # ── per-match state ──
        recv_orders = set()
        ack_next = [0]
        last_ack_time = [time.time()]
        last_force = [0.0]
        stop_udp = asyncio.Event()
        t_ping_base = [time.time()]
        cmd176_seen = [False]
        my_entity = {"id": None, "spawn": (0.0, 0.0, 0.0), "aid": None}
        rx_n = [0]
        ping_n = [0]
        ack_n = [0]
        tx_n = [0]  # packet log sampling counter (flood rokne ke liye)

        def _hs(h):
            return (f"msg=0x{h['msg_key']:02x} cmd={h['cmd']:<5} "
                    f"ord={h.get('orderId')!s:<4} flags={h['flags']} "
                    f"len={h['length']:<4} "
                    f"crc={'OK' if h['crc_ok'] else 'BAD'}")

        async def tx(pkt, label):
            try:
                await loop.sock_sendall(sock, pkt)
            except OSError as e:
                warn(f"{self.tag} send error: {e}")
                return
            h = decode_header(pkt, key, mask)
            tx_n[0] += 1
            # Sampling: pehle 10 packets + har 50th print karo. 1000+ bots
            # par har packet print karne se server hang ho jata tha.
            if tx_n[0] <= 10 or tx_n[0] % 50 == 0:
                print(f"[{_ts()}] → {self.tag} M#{self.uid} {label:<20} "
                      f"({len(pkt):>3}B) {_hs(h) if h else ''}", flush=True)

        rx_err = [0]

        async def rx(timeout=1.0):
            try:
                return await asyncio.wait_for(
                    loop.sock_recv(sock, 65536), timeout=timeout)
            except asyncio.TimeoutError:
                return None
            except OSError as e:
                # Windows UDP par transient ICMP reset (ConnectionResetError)
                # aam hai — isko socket-band mat samjho, warna session 2s me
                # khatam ho jata hai aur bot match me ruk hi nahi pata.
                # None = timeout jaisa treat karo; asal band hona 90s silence
                # check se pata chalega (keep-alive loop me).
                rx_err[0] += 1
                if rx_err[0] <= 3 or rx_err[0] % 50 == 0:
                    warn(f"{self.tag} recv error (ignored, session chalega): {e}")
                return None

        def body_plain(h, pkt):
            off = h["header_len"] + h.get("extra", 0)
            b = pkt[off:off + h["length"]]
            pl = udp_dec(b, key) if h["flags"] & 1 else b
            if h["flags"] & 1:
                pl = strip_tea_pad(pl)
            return pl

        async def send_ack(n, force=False):
            ack_n[0] += 1
            last_ack_time[0] = time.time()
            await tx(pkt_ack(n, key, mask, msg_key=0x68),
                     f"ACK next={n}" + (" (force)" if force else ""))

        async def handle(data):
            h = decode_header(data, key, mask)
            if not h:
                print(f"[{_ts()}] ← {self.tag} M#{self.uid} <bad> {len(data)}B",
                      flush=True)
                return None

            rx_n[0] += 1
            if rx_n[0] <= 10 or rx_n[0] % 50 == 0:
                print(f"[{_ts()}] ← {self.tag} M#{self.uid} {_hs(h)}", flush=True)

            if h["cmd"] == 176 and not cmd176_seen[0]:
                plain = body_plain(h, data)
                eid, aid, pos = parse_player_sync(plain)
                # Debug: cmd=176 is rare (once/session) — log raw body so
                # parser rejections (eid range etc.) are diagnosable.
                _off = h["header_len"] + h.get("extra", 0)
                _raw = data[_off:_off + h["length"]]
                _dec = udp_dec(_raw, key) if h["flags"] & 1 else _raw
                if PKT_DEBUG:
                    print(f"[{_ts()}] [176] {self.tag} M#{self.uid} rawlen={len(_raw)} "
                          f"declen={len(_dec)} dec0={_dec[0] if _dec else '-'} "
                          f"plainlen={len(plain)} hex={plain.hex()} "
                          f"rawhex={_raw.hex()} msgkey=0x{h['msg_key']:02x} "
                          f"dechex={_dec.hex()[:96]} parsed_eid={eid} aid={aid}", flush=True)
                # cmd=176 packet ka aana hi join-confirm hai. Body OB55 pe
                # decrypt nahi hoti (eid parse 0 aata hai), isliye sirf
                # eid-parsed case pe session rokna galat tha — packet
                # receipt pe JOINED maan ke ping/ACK lifetime tak chalao.
                cmd176_seen[0] = True
                if eid:
                    my_entity["id"] = eid
                    my_entity["spawn"] = pos
                    my_entity["aid"] = aid
                    ok(f"{self.tag} M#{self.uid} JOINED entity={eid}")
                else:
                    ok(f"{self.tag} M#{self.uid} JOINED (cmd176 received)")

            oid = h.get("orderId")
            if oid is not None and h["cmd"] != 2:
                recv_orders.add(oid)
                while ack_next[0] in recv_orders:
                    ack_next[0] += 1
                if oid >= ack_next[0]:
                    ack_next[0] = oid + 1

            if h["cmd"] != 2:
                await send_ack(max(1, ack_next[0]))
            return h

        async def ping_loop():
            # Fresh CRAFTLAND capture: first ping ~0.737s after UDP start,
            # then every ~1.017s; tick = 636748 + 2*elapsed_ms (32-bit).
            delay = PING_FIRST_DELAY - (time.time() - t_ping_base[0])
            if delay > 0:
                try:
                    await asyncio.wait_for(stop_udp.wait(), timeout=delay)
                    return
                except asyncio.TimeoutError:
                    pass
            while not stop_udp.is_set():
                tick = (PING_TICK_BASE + 2 * int(
                    (time.time() - t_ping_base[0]) * 1000)) & 0xFFFFFFFF
                try:
                    await loop.sock_sendall(sock, pkt_ping(tick, key, mask))
                    ping_n[0] += 1
                except OSError:
                    break
                try:
                    await asyncio.wait_for(stop_udp.wait(),
                                           timeout=PING_INTERVAL)
                    break
                except asyncio.TimeoutError:
                    pass

        async def force_ack_if_needed():
            now = time.time()
            if (recv_orders
                    and now - last_ack_time[0] > ACK_FORCE_AFTER
                    and now - last_force[0] > 0.2):
                last_force[0] = now
                highest = max(recv_orders) + 1
                if highest > ack_next[0]:
                    ack_next[0] = highest
                    await send_ack(highest, force=True)

        # ── start background ping right after connect (capture timing) ──
        ping_task = asyncio.create_task(ping_loop())

        try:
            # HELLO
            suffix = str(1000 + secrets.randbelow(9000))
            await tx(pkt_hello(str(account_id), suffix, key, mask),
                     f"HELLO suffix={suffix}")

            deadline = time.time() + 8.0
            while time.time() < deadline:
                data = await rx(0.5)
                if data is None:
                    continue
                if data == b"":
                    break
                h = await handle(data)
                if h and h["cmd"] == 1:
                    break

            # AUTH-3043 ×2 (fresh: order 0/1, msg_key 0x5a/0x5d, no extra)
            await tx(pkt_auth3043(1, account_id, match_id, key, mask,
                                  order_id=0, msg_key=0x5a), "AUTH-3043 #1")
            await tx(pkt_auth3043(2, account_id, match_id, key, mask,
                                  order_id=1, msg_key=0x5d), "AUTH-3043 #2")

            deadline = time.time() + 8.0
            while time.time() < deadline:
                data = await rx(0.5)
                if data is None:
                    continue
                if data == b"":
                    break
                h = await handle(data)
                if h and h["cmd"] in (3044, 3045):
                    break

            # AUTH-447 + AUTH-448 (back-to-back after ~0.84s, fresh order 2/3)
            await asyncio.sleep(AUTH447_DELAY)
            await tx(pkt_auth447(key, mask, order_id=2, msg_key=0x61),
                     "AUTH-447")
            await tx(pkt_auth448(account_id, match_id, room_code, room_name,
                                  key, mask, order_id=3, msg_key=0x5c,
                                  uid=match.get("login_uid") or str(account_id),
                                  region=match.get("region") or "IND"),
                     "AUTH-448")

            # Wait for cmd=176 (bounded)
            ent_deadline = time.time() + ENTITY_WAIT
            while time.time() < ent_deadline and not cmd176_seen[0]:
                if self.stop.is_set():
                    break
                data = await rx(0.4)
                if data is None:
                    await force_ack_if_needed()
                    continue
                if data == b"":
                    break
                await handle(data)

            self.joined = cmd176_seen[0]
            if self.joined:
                self.entity_id = my_entity["id"]
            self.join_confirmed.set()

            if not self.joined:
                warn(f"{self.tag} M#{self.uid} no cmd=176 — session ends")
                return

            # ── keep pinging + ACKing for `lifetime` ──
            # Lifetime counts from JOIN (cmd=176), not from UDP connect,
            # so the bot stays in match for the full selected duration.
            deadline = time.time() + self.lifetime
            last_report = time.time()
            last_rx = [time.time()]
            while (time.time() < deadline
                   and not self.stop.is_set()
                   and not stop_udp.is_set()):
                data = await rx(0.5)
                if data is None:
                    await force_ack_if_needed()
                    if time.time() - last_rx[0] > 300:
                        warn(f"{self.tag} M#{self.uid} 300s se koi packet nahi — server gaya lagta hai, session ends")
                        break
                    if time.time() - last_report > 30:
                        el = time.time() - t_ping_base[0]
                        info(f"{self.tag} M#{self.uid} t+{el:.0f}s "
                             f"rx={rx_n[0]} ping={ping_n[0]} ack={ack_n[0]}")
                        last_report = time.time()
                    continue
                if data == b"":
                    warn(f"{self.tag} M#{self.uid} socket closed by server "
                         f"at t+{time.time()-t_ping_base[0]:.0f}s")
                    break
                last_rx[0] = time.time()
                await handle(data)

            el = time.time() - t_ping_base[0]
            ok(f"{self.tag} M#{self.uid} match finished: {el:.0f}s "
               f"rx={rx_n[0]} ping={ping_n[0]} ack={ack_n[0]}")

        except asyncio.CancelledError:
            raise
        except Exception as e:
            err(f"{self.tag} M#{self.uid} session crashed: {e!r}")
        finally:
            self.ended_at = time.time()
            self.join_confirmed.set()   # never let the account loop hang
            stop_udp.set()
            if ping_task and not ping_task.done():
                ping_task.cancel()
            await asyncio.gather(ping_task, return_exceptions=True)
            try:
                sock.close()
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════
#  Per-account loop
# ═══════════════════════════════════════════════════════════════════════

async def sleep_with_stop(delay: float, stop_event: asyncio.Event) -> bool:
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=delay)
        return True
    except asyncio.TimeoutError:
        return False


# Live like counter (UI me dikhta hai; har server start par 0 se shuru)
LIKE_STATS = {"ok": 0, "fail": 0}
_LIKE_STATS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "likes_stats.json")
_LIKE_STATS_LAST_SAVE = [0.0]


def _load_like_stats():
    try:
        with open(_LIKE_STATS_PATH, encoding="utf-8") as _f:
            _d = json.load(_f)
        LIKE_STATS["ok"] = int(_d.get("ok") or 0)
        LIKE_STATS["fail"] = int(_d.get("fail") or 0)
    except Exception:
        pass


def _save_like_stats(force=False):
    _now = time.time()
    if not force and _now - _LIKE_STATS_LAST_SAVE[0] < 5:
        return
    _LIKE_STATS_LAST_SAVE[0] = _now
    try:
        _tmp = _LIKE_STATS_PATH + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump(LIKE_STATS, _f)
        os.replace(_tmp, _LIKE_STATS_PATH)
    except Exception:
        pass


_load_like_stats()
# Purane run ka real counter file se aata hai (_load_like_stats). Import par
# use overwrite mat karo, warna har server restart par counter reset ho jata
# hai aur likes_stats.json corrupt hota hai.
LIKE_BASE = 2692


async def _auto_workshop_like(tag, uid, match):
    """Bot apna match khatam karke khud map ko workshop like dega.
    HAR match khatam hone par like jayega — ek hi account multiple baar
    like bhej sakta hai (jitni baar match khelega, utni baar like)."""
    code = str((match or {}).get("room_code") or "").strip()
    jwt = str((match or {}).get("jwt") or "")
    if not code or not jwt:
        return
    try:
        from protocol import send_workshop_like
        await asyncio.to_thread(send_workshop_like, jwt, code)
        LIKE_STATS["ok"] += 1
        _save_like_stats()
        ok(f"{tag} ♥ workshop like diya (code={code}) · total likes={LIKE_STATS['ok']}")
    except Exception as e:
        LIKE_STATS["fail"] += 1
        _save_like_stats()
        err(f"{tag} workshop like fail: {str(e)[:140]}")


async def run_account(*, idx: int, total: int, uid: str, pwd: str,
                      raw_match_start: bytes,
                      rejoin_delay: float,
                      state: GlobalState,
                      region: str = None,
                      lifetime: float = MATCH_LIFETIME):
    """STABLE mode: ek account = ek session. Join hone ke baad bot session
    tab tak nahi chhodta jab tak server match khatam na kare, socket band
    na ho, 90s silence na ho ya user STOP na dabaye — phir 2s me wapas
    join. Connect/disconnect cycle nahi hoga."""
    tag = f"[{idx}/{total}·{uid}]"
    iteration = 0
    fail_streak = 0

    while not state.stop.is_set():
        if uid in state.dead_uids:
            info(f"{tag} deleted (2x MajorLogin failed) — bot band")
            break
        if not await state.reserve():
            await sleep_with_stop(2.0, state.stop)
            continue

        iteration += 1
        session = None
        committed = False

        print()
        print(f"{'─' * 70}")
        print(f"  {tag} iter {iteration} · {state.summary()}")
        print(f"{'─' * 70}", flush=True)

        try:
            async with state.login_sem:
                match = await phase2_send_and_wait(uid, pwd, raw_match_start,
                                                   region)
            if not match:
                fail_streak += 1
                # Exponential backoff: 5s -> 10s -> 20s -> 40s (cap 60s).
                # OAuth 429 rate-limit par har bot ka 5s retry IP ko aur
                # throttle kar deta tha — backoff se limit thandi hoti hai.
                _bd = min(5.0 * (2 ** min(fail_streak - 1, 3)), 60.0)
                warn(f"{tag} phase ② failed — {_bd:g}s me retry (streak {fail_streak})")
                await state.release_attempt()
                if uid in state.dead_uids:
                    info(f"{tag} deleted (MajorLogin failed) — bot band")
                    break
                await sleep_with_stop(_bd, state.stop)
                continue
            fail_streak = 0

            # User jitna Match Time set karega bot utne second game me
            # rahega (deadline = join time + lifetime), phir turant rejoin.
            session = MatchSession(tag, match, lifetime)
            session.start()
            await session.join_confirmed.wait()

            if not session.joined:
                warn(f"{tag} ✗ not joined — 5s me retry")
                await state.release_attempt()
                await session.stop_now()
                session = None
                await sleep_with_stop(min(rejoin_delay, 5.0), state.stop)
                continue

            committed = await state.commit_join()
            if not committed:
                warn(f"{tag} joined but slots full — dobara try karega")
                await session.stop_now()
                session = None
                await sleep_with_stop(5.0, state.stop)
                continue

            ok(f"{tag} ✓ JOINED entity={session.entity_id}  "
               f"({state.joined}/{state.max} in game)")
            await session.task
            # ANTIBAN DISABLED: await _auto_workshop_like(tag, uid, match)
            await state.release_join()
            committed = False
            session = None
            _delay = max(0.5, float(rejoin_delay or 3.0))
            info(f"{tag} session khatam — {_delay:g}s me wapas join karega (selected delay)")
            await sleep_with_stop(_delay, state.stop)

        except asyncio.CancelledError:
            if session:
                await session.stop_now()
            if committed:
                await state.release_join()
            raise
        except Exception as e:
            err(f"{tag} iter {iteration} crashed: {e!r}")
            if committed:
                await state.release_join()
            else:
                await state.release_attempt()
            if session:
                await session.stop_now()
            await sleep_with_stop(5.0, state.stop)


# ═══════════════════════════════════════════════════════════════════════
#  Orchestrator
# ═══════════════════════════════════════════════════════════════════════

async def main_async(accounts: list[dict], map_code: str,
                     rejoin_delay: float, max_matches: int,
                     lifetime: float):
    try:
        raw = phase1_build_match_start(map_code)
    except Exception as e:
        err(f"phase ① failed: {e}")
        return

    state = GlobalState(max_matches)

    ok(f"launching {len(accounts)} account(s)  "
       f"(target={max_matches} matches, rejoin={rejoin_delay}s, "
       f"match_lifetime={lifetime:.0f}s)")

    tasks = [
        asyncio.create_task(run_account(
            idx=i, total=len(accounts),
            uid=acc["uid"], pwd=acc["password"],
            raw_match_start=raw,
            rejoin_delay=rejoin_delay,
            state=state,
            region=acc.get("region"),
            lifetime=lifetime,
        ))
        for i, acc in enumerate(accounts, 1)
    ]

    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        info("cancelling all account tasks…")
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    finally:
        print()
        print("=" * 70)
        print(f"  FINAL: {state.summary()}")
        print("=" * 70)


# ═══════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("  FF · BULK launcher  (600 cap · per-match 600 s background ping)")
    print("=" * 70)

    accounts_file = input("Accounts JSON [accounts.json]: ").strip() or "accounts.json"
    try:
        accounts = load_accounts(accounts_file)
    except Exception as e:
        print(f"[-] cannot load {accounts_file}: {e}")
        return
    if not accounts:
        print("[-] no valid accounts found")
        return
    print(f"[i] loaded {len(accounts)} account(s)")

    print()
    print("Map code (blank = default Q07D64):")
    print("  · 6-char BR code     e.g. B01013, Q07D64")
    print("  · 36-char Craftland  e.g. 068B6C8B…Q465")
    print("  · #FREEFIRE<id>[/N]  Craftland full form")
    map_code = input("Map Code: ").strip()
    if map_code.startswith("#"):
        map_code = map_code[1:].strip()

    r = input("Delay between matches (s) [3]: ").strip()
    try:
        rejoin = float(r) if r else 3.0
    except ValueError:
        rejoin = 3.0

    m = input("Total matches to complete (global) [600]: ").strip()
    try:
        max_matches = int(m) if m else 600
    except ValueError:
        max_matches = 600
    if max_matches <= 0:
        max_matches = 600

    lf = input(f"Per-match lifetime in seconds [600]: ").strip()
    try:
        lifetime = float(lf) if lf else MATCH_LIFETIME
    except ValueError:
        lifetime = MATCH_LIFETIME

    print()
    print(f"[i] cap={max_matches}  rejoin={rejoin}s  lifetime={lifetime:.0f}s")

    try:
        asyncio.run(main_async(accounts, map_code, rejoin,
                               max_matches, lifetime))
    except KeyboardInterrupt:
        print("\n[i] interrupted")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[i] interrupted")
