"""FF launcher with three explicit phases:

  ① BUILD MATCH-START   — inject user's map code into the correct template
  ② SEND + WAIT UDP SRV — login → TCP handshake → send MATCH-START → get 0e00 reply
  ③ START UDP TASK      — HELLO / AUTH-3043 / AUTH-448 / cmd=176 / session

After cmd=176, every received packet carrying an orderId is ACKed.
"""

import asyncio
import os
import getpass
import secrets
import socket
import time

from constants import (
    MATCH_OPCODE, PRELOAD_HEX,
    CONNECT_TIMEOUT, PRELOAD_WAIT, MATCH_WAIT, TCP_HEARTBEAT,
    ENTITY_WAIT, PING_INTERVAL, IDLE_INTERVAL, ACK_FORCE_AFTER,
    DEFAULT_MASK, PING_TICK_BASE, PING_FIRST_DELAY,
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

# Packet-level hex dumps OFF by default (clean terminal).
PKT_DEBUG = os.environ.get("CRAFTLAND_PKT", "") == "1"


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ① — BUILD MATCH-START with the user's map code
# ═══════════════════════════════════════════════════════════════════════

def phase1_build_match_start(map_code: str) -> bytes:
    """Build the MATCH-START plaintext and verify the map code is embedded."""
    hdr("PHASE ① — Build MATCH-START with your map code")

    # Parse the map code first so we fail loudly on bad input
    try:
        map_id, is_craftland = parse_map_code(map_code)
    except ValueError as e:
        err(f"cannot parse map code: {e}")
        raise

    if map_id is None:
        info("no map code supplied → using default BR template (Q07D64)")
    else:
        kind = "CRAFTLAND" if is_craftland else "STANDARD BR"
        ok(f"map code: {map_id!r}  ({kind}, {len(map_id)} chars)")

    # Build the packet bytes
    raw = build_match_start(map_code)

    info(f"MATCH-START built: {len(raw)} bytes")
    info(f"head: {raw[:32].hex()}")
    info(f"tail: {raw[-32:].hex()}")

    # Verify the map code actually ended up inside the packet
    if map_id:
        short = map_id.encode()
        short_ok = short in raw

        if short_ok:
            ok(f"short form embedded ✓  ({map_id!r})")
        else:
            err(f"short form NOT embedded ✗  ({map_id!r})")

        if is_craftland:
            full = f"#FREEFIRE{map_id}".encode()
            if full in raw:
                ok(f"full form embedded ✓  (#FREEFIRE{map_id}/1)")
            else:
                err("full form NOT embedded ✗")
                short_ok = False

        if not short_ok:
            raise RuntimeError("map code not found in built MATCH-START — aborting")

    return raw


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ② — TCP: login → handshake → send MATCH-START → wait UDP server
# ═══════════════════════════════════════════════════════════════════════

async def phase2_send_and_wait(uid: str, pwd: str, raw_match_start: bytes,
                               region: str = None):
    """Do the full TCP dance and return the UDP server info dict (or None)."""
    hdr("PHASE ② — TCP login → AUTH → 1d14 → preload → send MATCH-START → wait 0e00")

    try:
        from protocol import proxy_for
        _proxy = proxy_for(uid)
        s = await asyncio.to_thread(login, uid, pwd, region, _proxy)
    except Exception as e:
        err(f"login failed: {e}")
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

    try:
        # ── AUTH ──
        # AUTH — real-client format (fresh CRAFTLAND capture 2026-12-21):
        # 26B header: byte0(variable) region | acc_id(8) | kts(4) | 00000000
        # | kts+1(4) | len(4) | AES(jwt). kts+1 field zaroori hai.
        enc = aes_enc(s["jwt"].encode(), s["key"], s["iv"])
        kts = int(s["kts"])
        auth = tcp_auth_header(s["acc_id"], s["region"], kts, enc)
        writer.write(auth)
        await writer.drain()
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

        # ── 1d14 (~0.65s after AUTH in fresh capture) ──
        c = (
            _fv(1, 6)
            + _fb(2, _fv(1, 3) + _fs(2, client_build_id())
                  + _fv(3, 2) + _fv(4, 1))
        )
        writer.write(tcp_frame("1d14", c, s["key"], s["iv"]))
        await writer.drain()
        ok("1d14 sent")

        await asyncio.sleep(TCP_PRELOAD_DELAY)

        # ── PRELOAD ──
        ok(f"sending preload {MATCH_OPCODE}/{PRELOAD_HEX}")
        writer.write(tcp_frame(MATCH_OPCODE, bytes.fromhex(PRELOAD_HEX),
                               s["key"], s["iv"]))
        await writer.drain()

        pre_deadline = time.time() + PRELOAD_WAIT
        pre_ok = False
        while time.time() < pre_deadline:
            f = await fr.next_frame(timeout=0.5)
            if not f:
                if reader.at_eof():
                    err("server closed during preload")
                    return None
                continue
            op, payload = f
            if op.hex() == "df00":
                info(f"df00 {len(payload)}B")
                continue
            if op.hex() != "0e00":
                info(f"RX {op.hex()} {len(payload)}B")
                continue
            tree = parse_proto(payload)
            f4 = _first(tree, 4)
            info(f"0e00 field4={f4} len={len(payload)}")
            if to_int(f4) == 32:
                pre_ok = True
                break

        if pre_ok:
            ok("preload ack received")
        else:
            warn("no preload ack — proceeding anyway")

        # ── SEND MATCH-START (with user's map code) ──
        ok(f"sending MATCH-START ({len(raw_match_start)}B, "
           f"map code already embedded)")
        wire = tcp_frame(MATCH_OPCODE, raw_match_start, s["key"], s["iv"])
        writer.write(wire)
        await writer.drain()
        ok("MATCH-START sent")

        # ── WAIT FOR UDP SERVER IN 0e00 field4=16 ──
        info(f"waiting ≤{MATCH_WAIT}s for server 0e00 field4=16 (UDP server)…")
        deadline = time.time() + MATCH_WAIT
        frames = 0

        while time.time() < deadline:
            f = await fr.next_frame(timeout=1.0)
            if not f:
                if reader.at_eof():
                    err("server closed before match response")
                    break
                continue

            frames += 1
            op, payload = f

            if op.hex() == "df00":
                info(f"df00 {len(payload)}B")
                continue
            if op.hex() != "0e00":
                info(f"RX {op.hex()} {len(payload)}B")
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

                        ok(f"UDP server received: {udp}")
                        ok(f"UDP key   : {udp_key}")
                        ok(f"mask      : {mask}")
                        ok(f"match_id  : {match_id}")
                        ok(f"room_code : {room_code!r}")
                        ok(f"room_name : {room_name!r}")

                        return {
                            "writer": writer, "fr": fr, "stop": stop,
                            "session": s,
                            "udp_server": udp, "udp_key": udp_key,
                            "match_id": match_id,
                            "account_id": int(s["acc_id"]),
                            "room_code": room_code, "room_name": room_name,
                            "mask": mask,
                            "login_uid": str(uid), "region": s["region"],
                            "jwt": s["jwt"],
                            "open_id": s.get("open_id"),
                            "access_token": s.get("access_token"),
                        }

            # Recursive fallback in case field 5 shape differs
            udp = find_udp_server(tree)
            if udp:
                ok(f"UDP server (fallback): {udp}")
                return {
                    "writer": writer, "fr": fr, "stop": stop,
                    "session": s,
                    "udp_server": udp, "udp_key": "",
                    "match_id": 0,
                    "account_id": int(s["acc_id"]),
                    "room_code": "", "room_name": "",
                    "mask": DEFAULT_MASK,
                    "login_uid": str(uid), "region": s["region"],
                    "jwt": s["jwt"],
                    "open_id": s.get("open_id"),
                    "access_token": s.get("access_token"),
                }

        err(f"no UDP server within {MATCH_WAIT}s ({frames} frames)")
        return None

    finally:
        if bt is not None and not bt.done():
            stop.set()
            try:
                await asyncio.wait_for(bt, timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                bt.cancel()


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ③ — Start the UDP task (HELLO → AUTH → cmd=176 → session)
# ═══════════════════════════════════════════════════════════════════════

async def phase3_start_udp(match: dict, duration: float):
    hdr("PHASE ③ — UDP join (HELLO → AUTH-3043 ×2 → AUTH-448 → cmd=176)")

    udp_server = match["udp_server"]
    key_hex = match["udp_key"]
    mask = match["mask"] or DEFAULT_MASK
    account_id = match["account_id"]
    match_id = match["match_id"]
    room_code = match["room_code"]
    room_name = match["room_name"]

    try:
        key = bytes.fromhex(key_hex)
    except Exception:
        err("bad udp_key")
        return None

    if len(key) != 16:
        err("udp_key must be 16 bytes")
        return None

    if not (isinstance(mask, str) and len(mask) == 5
            and sorted(mask) == list("01234")):
        warn(f"invalid mask {mask!r} → default {DEFAULT_MASK}")
        mask = DEFAULT_MASK

    try:
        host, port = udp_server.rsplit(":", 1)
        port = int(port)
    except Exception as e:
        err(f"invalid UDP server: {e}")
        return None

    ip = await resolve_host(host)
    info(f"UDP target: {udp_server}  (resolved {ip})")

    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)

    try:
        sock.connect((ip, port))
    except OSError as e:
        err(f"UDP connect failed: {e}")
        sock.close()
        return None

    ok("UDP socket connected")

    recv_orders = set()
    ack_next = [0]
    ack_sent = [0]
    last_ack_time = [time.time()]
    last_force = [0.0]
    stop_udp = asyncio.Event()
    t_udp_base = [time.time()]
    my_entity = {"id": None, "spawn": (0.0, 0.0, 0.0), "aid": None}
    cmd176_seen = [False]

    def _hs(h):
        return (f"msg=0x{h['msg_key']:02x} cmd={h['cmd']:<5} "
                f"ord={h.get('orderId')!s:<4} flags={h['flags']} "
                f"len={h['length']:<4} "
                f"crc={'OK' if h['crc_ok'] else 'BAD'}")

    async def tx(pkt, label):
        try:
            await loop.sock_sendall(sock, pkt)
        except OSError as e:
            warn(f"send error: {e}")
            return
        h = decode_header(pkt, key, mask)
        print(f"[{_ts()}] → {label:<24} ({len(pkt):>3}B) "
              f"{_hs(h) if h else ''}", flush=True)

    async def rx(timeout=1.0):
        try:
            return await asyncio.wait_for(
                loop.sock_recv(sock, 65536), timeout=timeout)
        except asyncio.TimeoutError:
            return None
        except OSError as e:
            warn(f"recv error (ignored): {e}")
            return None

    def body_plain(h, pkt):
        off = h["header_len"] + h.get("extra", 0)
        b = pkt[off:off + h["length"]]
        pl = udp_dec(b, key) if h["flags"] & 1 else b
        if h["flags"] & 1:
            pl = strip_tea_pad(pl)
        return pl

    async def send_ack(n, force=False):
        ack_sent[0] = n
        last_ack_time[0] = time.time()
        await tx(pkt_ack(n, key, mask, msg_key=0x68),
                 f"ACK next={n}" + (" (force)" if force else ""))

    async def handle(data):
        h = decode_header(data, key, mask)
        if not h:
            print(f"[{_ts()}] ← <bad> {len(data)}B", flush=True)
            return None

        print(f"[{_ts()}] ← {_hs(h)}", flush=True)

        if h["cmd"] == 176 and not cmd176_seen[0]:
            plain = body_plain(h, data)
            info(f"cmd=176 body len={len(plain)} head={plain[:32].hex()}")
            eid, aid, pos = parse_player_sync(plain)
            # cmd=176 packet ka aana hi join-confirm hai. OB56 body ka
            # layout alag hai (URL wala resource block) — eid parse 0 aata
            # hai, isliye receipt ko hi JOINED maante hain (app.py jaisa).
            cmd176_seen[0] = True
            if eid == 0:
                ok("cmd=176 received (eid parse nahi hua — receipt se "
                   "joined maana)")
            else:
                my_entity["id"] = eid
                my_entity["spawn"] = pos
                my_entity["aid"] = aid
                ok(f"PLAYER ENTITY FOUND: {eid}")

        oid = h.get("orderId")
        if oid is not None and h["cmd"] != 2:
            recv_orders.add(oid)
            while ack_next[0] in recv_orders:
                ack_next[0] += 1

        # After cmd=176 → ACK everything; before → ACK reliable in-order only
        if cmd176_seen[0]:
            if oid is not None and h["cmd"] != 2:
                target = max(ack_next[0], oid + 1)
                if target > ack_sent[0]:
                    if target > ack_next[0]:
                        ack_next[0] = target
                    await send_ack(target)
        else:
            if (h["flags"] & 1 and h["cmd"] != 2
                    and ack_next[0] > ack_sent[0]):
                await send_ack(ack_next[0])

        return h

    async def wait_for(pred, label, timeout):
        info(f"[{label}] waiting ≤{timeout:.0f}s")
        t0 = time.time()
        got = None
        while time.time() - t0 < timeout:
            data = await rx(timeout=0.5)
            if data is None:
                continue
            if data == b"":
                break
            h = await handle(data)
            if h and pred(h):
                got = h
                break
        if got:
            ok(f"[{label}] received")
        else:
            warn(f"[{label}] not received")
        return got

    async def udp_ping_loop():
        # Fresh CRAFTLAND capture: first ping ~0.737s after UDP start,
        # then every ~1.017s; tick = 636748 + 2*elapsed_ms (32-bit).
        delay = PING_FIRST_DELAY - (time.time() - t_udp_base[0])
        if delay > 0:
            try:
                await asyncio.wait_for(stop_udp.wait(), timeout=delay)
                return
            except asyncio.TimeoutError:
                pass
        while not stop_udp.is_set():
            tick = (PING_TICK_BASE + 2 * int(
                (time.time() - t_udp_base[0]) * 1000)) & 0xFFFFFFFF
            try:
                await loop.sock_sendall(sock, pkt_ping(tick, key, mask))
            except OSError:
                break
            try:
                await asyncio.wait_for(stop_udp.wait(), timeout=PING_INTERVAL)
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

    tasks = []

    try:
        # ── HELLO ──
        suffix = str(1000 + secrets.randbelow(9000))
        await tx(pkt_hello(str(account_id), suffix, key, mask),
                 f"HELLO suffix={suffix}")
        await wait_for(
            lambda h: h["cmd"] == 1,
            "HELLO echo", 8.0)

        # ── AUTH-3043 ×2 (fresh: order 0/1, msg_key 0x5a/0x5d, no extra) ──
        await tx(pkt_auth3043(1, account_id, match_id, key, mask,
                              order_id=0, msg_key=0x5a),
                 "AUTH-3043 #1")
        await tx(pkt_auth3043(2, account_id, match_id, key, mask,
                              order_id=1, msg_key=0x5d),
                 "AUTH-3043 #2")
        await wait_for(lambda h: h["cmd"] in (3044, 3045), "3044/3045", 8.0)

        # ── AUTH-447 + AUTH-448 (back-to-back after ~0.84s, fresh 2/3) ──
        info("waiting 0.84s before AUTH-447/448 (fresh capture)")
        await asyncio.sleep(AUTH447_DELAY)

        await tx(pkt_auth447(key, mask, order_id=2, msg_key=0x61),
                 "AUTH-447")
        await tx(pkt_auth448(account_id, match_id, room_code, room_name,
                             key, mask, order_id=3, msg_key=0x5c,
                             uid=match.get("login_uid") or str(account_id),
                             region=match.get("region") or "IND"),
                 "AUTH-448")

        # ── WAIT FOR CMD 176 ──
        hdr(f"Waiting for cmd=176 ≤{ENTITY_WAIT}s")
        ent_deadline = time.time() + ENTITY_WAIT
        while time.time() < ent_deadline and not cmd176_seen[0]:
            data = await rx(timeout=0.4)
            if data is None:
                await force_ack_if_needed()
                continue
            if data == b"":
                warn("socket closed before cmd=176")
                break
            await handle(data)

        if cmd176_seen[0]:
            ok("cmd=176 received")
        else:
            warn(f"cmd=176 NOT received in {ENTITY_WAIT}s")

        # ── SESSION ──
        if duration > 0:
            info(f"running session for {duration:.0f}s "
                 f"(joined={cmd176_seen[0]})")
            tasks = [
                asyncio.create_task(udp_ping_loop()),
            ]
            t0 = time.time()
            while time.time() - t0 < duration:
                data = await rx(timeout=0.5)
                if data is None:
                    await force_ack_if_needed()
                    continue
                if data == b"":
                    warn("socket closed — session ended")
                    break
                await handle(data)

        # ── FINAL REPORT ──
        joined = cmd176_seen[0]
        print()
        print("=" * 70)
        if joined:
            x, y, z = my_entity["spawn"]
            ok("╔═══════════════════════════════════════════════════════════════╗")
            ok("║       PLAYER JOINED THE MATCH (cmd=176)                       ║")
            ok("╠═══════════════════════════════════════════════════════════════╣")
            ok(f"║ Entity ID  : {str(my_entity['id']):<48}║")
            ok(f"║ Account ID : {str(my_entity['aid']):<48}║")
            ok(f"║ Spawn      : ({x:>8.2f}, {y:>8.2f}, {z:>8.2f}){'':<20}║")
            ok("╚═══════════════════════════════════════════════════════════════╝")
        else:
            warn("cmd=176 never arrived — session completed")
        print("=" * 70)
        print()

        return {
            "joined": joined,
            "entity_id": my_entity["id"],
            "spawn": my_entity["spawn"],
            "account_id": my_entity["aid"],
        }

    finally:
        stop_udp.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        sock.close()


# ═══════════════════════════════════════════════════════════════════════
#  ORCHESTRATION
# ═══════════════════════════════════════════════════════════════════════

async def run(uid: str, pwd: str, map_code: str, duration: float,
              region: str = None):
    # ① Build MATCH-START with user map code
    try:
        raw = phase1_build_match_start(map_code)
    except Exception as e:
        err(f"phase ① failed: {e}")
        return

    # ② Send it and wait for the UDP server
    match = await phase2_send_and_wait(uid, pwd, raw, region)
    if not match:
        err("phase ② failed — no UDP server")
        return

    # ③ Start the UDP task
    try:
        result = await phase3_start_udp(match, duration)
        if result:
            print()
            print(f"RESULT: joined={result['joined']} "
                  f"entity={result['entity_id']} spawn={result['spawn']}")
    finally:
        match["stop"].set()
        try:
            match["writer"].close()
            await match["writer"].wait_closed()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("  FF · PHASE ① BUILD MATCH-START → ② SEND → ③ UDP JOIN")
    print("=" * 70)

    uid = input("UID: ").strip()
    pwd = getpass.getpass("Password: ").strip()
    if not uid or not pwd:
        print("[-] UID and password required")
        return
    region = input("Region [auto] (IND/BD/USA/BR/...): ").strip().upper() or None

    d = input("Session duration seconds [Enter=60]: ").strip()
    try:
        dur = float(d) if d else 60.0
    except ValueError:
        dur = 60.0

    print()
    print("Map code — any of:")
    print("  · blank                    → default Q07D64")
    print("  · 6-char BR code           → e.g. B01013, Q07D64")
    print("  · 36-char Craftland ID     → e.g. 068B6C8B…Q465")
    print("  · #FREEFIRE<id>[/N]        → Craftland full form")
    map_code = input("Map Code: ").strip()
    if map_code.startswith("#"):
        map_code = map_code[1:].strip()
    print(f"[i] map code: {map_code or '<default>'}")

    try:
        asyncio.run(run(uid, pwd, map_code, dur, region))
    except KeyboardInterrupt:
        print("\n[i] interrupted")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[i] interrupted")
