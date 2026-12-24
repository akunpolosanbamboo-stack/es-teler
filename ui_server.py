"""Craftland Ultra Pro — Crash-Free High-Performance VPS & Termux Server.

Zero-dependency Python 3 server wrapping app.py, protocol.py, and constants.py.
Optimized for 1,000+ accounts with O(1) log status matching and revision-based polling.
"""

import argparse
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import io
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import app as bulk_app
import constants
import protocol as game_protocol

try:
    import uvloop  # type: ignore
    HAS_UVLOOP = True
except Exception:
    HAS_UVLOOP = False

AUTH_USER = os.environ.get("CRAFTLAND_USER", "admin")
AUTH_PASS = os.environ.get("CRAFTLAND_PASS", "craftland123")
ACTIVE_TOKENS: set[str] = set()
UID_TOKEN_RE = re.compile(r"\b(\d{6,14})\b|\[([A-Za-z0-9]{4,12})(?:#|\])")


def detect_environment() -> str:
    if os.environ.get("TERMUX_VERSION") or os.path.exists("/data/data/com.termux"):
        return "Termux"
    if sys.platform.startswith("win"):
        return "Windows"
    if sys.platform == "darwin":
        return "macOS"
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY") or not os.environ.get("DISPLAY"):
        return "Linux VPS"
    return "Linux Desktop"


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _norm_account_entry(x):
    """Ek entry (dict/str/list) ko {uid, password, ...extra} me badle. None = invalid."""
    if isinstance(x, (list, tuple)):
        if len(x) >= 2:
            uid, pwd = str(x[0]).strip(), str(x[1]).strip()
            return {"uid": uid, "password": pwd} if uid and pwd else None
        return None
    if isinstance(x, str):
        s = x.strip()
        m = re.match(r"^([^\s:|,;]+)\s*[:|,;\t]\s*(.+)$", s) or re.match(r"^([^\s]+)\s+(.+)$", s)
        if not m:
            return None
        uid, pwd = m.group(1).strip(), m.group(2).strip()
        return {"uid": uid, "password": pwd} if uid and pwd else None
    if not isinstance(x, dict):
        return None
    lc = {}
    for k, v in x.items():
        lc[re.sub(r"[^a-z0-9]", "", str(k).lower())] = v

    def pick(*keys):
        for kk in keys:
            v = lc.get(kk)
            if v is not None and str(v).strip() != "":
                return str(v).strip()
        return ""

    uid = pick("uid", "userid", "user", "loginuid", "gameuid", "id", "username", "login", "accountid")
    pwd = pick("password", "pass", "pwd", "passwd", "pin")
    if not uid or not pwd:
        return None
    out = dict(x)
    out["uid"] = uid
    out["password"] = pwd
    return out


def normalize_account_entries(body):
    """Bulk upload ke saare common JSON shapes ko entries list me badle:
    [..] array, {accounts/data/users/...:[..]} wrapper, {uid:password} map,
    {uid:{password:..}} map, single {uid,password} object, 'uid:pass' strings."""
    arr = None
    if isinstance(body, list):
        arr = body
    elif isinstance(body, dict):
        wrap = None
        for k, v in body.items():
            if str(k).lower() in ("accounts", "data", "users", "items", "list", "records", "results", "fleet", "ids") and isinstance(v, list):
                wrap = v
                break
        if wrap is not None:
            arr = wrap
        elif _norm_account_entry(body):
            arr = [body]
        else:
            vals = list(body.values())
            if vals and all(isinstance(v, str) for v in vals):
                arr = [{"uid": str(k), "password": v} for k, v in body.items()]
            elif vals and all(isinstance(v, dict) for v in vals):
                arr = [dict({"uid": str(k)}, **v) for k, v in body.items()]
            else:
                arr = [body]
    else:
        return body  # invalid shape — caller 400 dega
    out = []
    for x in arr or []:
        e = _norm_account_entry(x)
        if e:
            out.append(e)
    return out


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LogCapture(io.TextIOBase):
    def __init__(self, orig_stream, controller):
        self.orig = orig_stream
        self.controller = controller
        self._buf = ""
        self._lock = threading.Lock()

    def write(self, s):
        if self.orig:
            try:
                self.orig.write(s)
            except Exception:
                pass
        with self._lock:
            self._buf += s
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                line = line.rstrip("\r")
                if line.strip():
                    self.controller.push_log(line)
        return len(s)

    def flush(self):
        if self.orig:
            try:
                self.orig.flush()
            except Exception:
                pass


class LauncherController:
    def __init__(self):
        self.lock = threading.RLock()
        self.logs = deque(maxlen=1500)
        self.log_seq = 0
        self.accounts_rev = 1
        self.running = False
        self.started_at = None
        self.map_code = "#FREEFIRE58AE288D9791AED7096EEF7F8F714C8FQ905"
        self.rejoin_delay = 3.0
        self.max_matches = 600
        self.lifetime = float(constants.MATCH_LIFETIME)
        self.accounts = []
        self.uid_index = {}
        self.tail_index = {}
        self.major_login_fails = {}
        self.blacklist_scan = {"running": False, "checked": 0, "total": 0, "found": 0, "deleted": 0, "done": False, "error": None, "threads": 10, "errors": 0}
        self.account_tasks = {}
        self.accounts_path = os.path.join(BASE_DIR, "accounts.json")
        self.banned_path = os.path.join(BASE_DIR, "banned_uids.json")
        self.banned_uids = self._load_banned_uids()
        self.state = None
        self.loop = None
        self.task = None
        self.thread = None
        self.raw_match_start = None
        self.extra_tasks = set()
        self.last_error = None
        self.env_name = detect_environment()
        self._load_default_accounts()

    def _load_banned_uids(self):
        try:
            p = os.path.join(BASE_DIR, "banned_uids.json")
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    data = data.get("banned_guest_uids", [])
                return set(str(x) for x in data)
        except Exception:
            pass
        return set()

    def _save_banned_uids(self):
        try:
            with open(self.banned_path, "w", encoding="utf-8") as f:
                json.dump(sorted(self.banned_uids), f, indent=2)
        except Exception:
            pass

    def _mark_banned(self, uids):
        new = [u for u in uids if u not in self.banned_uids]
        if new:
            self.banned_uids.update(new)
            self._save_banned_uids()
        return new

    def _rebuild_indices(self):
        self.uid_index = {}
        self.tail_index = {}
        for acc in self.accounts:
            uid = acc["uid"]
            self.uid_index[uid] = acc
            if len(uid) >= 4:
                self.tail_index[uid[-4:]] = acc
        self.accounts_rev += 1

    def _load_default_accounts(self):
        if os.path.exists(self.accounts_path):
            try:
                loaded = bulk_app.load_accounts(self.accounts_path)
                self.accounts = [
                    {
                        "uid": a["uid"],
                        "password": a["password"],
                        "ingame_name": a.get("ingame_name", ""),
                        "ingame_uid": a.get("ingame_uid", ""),
                        "honour_score": a.get("honour_score"),
                        "region": a.get("region", ""),
                        "game_uid": a.get("game_uid", ""),
                        "account_id": a.get("account_id", ""),
                        "nickname": a.get("nickname", ""),
                        "status": "available",
                        "joined": 0,
                    }
                    for a in loaded
                ]
                self._rebuild_indices()
            except Exception:
                self.accounts = []

    def push_log(self, raw_line: str):
        level = "info"
        if "[+]" in raw_line:
            level = "ok"
        elif "[!]" in raw_line:
            level = "warn"
        elif "[-]" in raw_line:
            level = "err"
        elif raw_line.startswith("====") or "PHASE" in raw_line:
            level = "hdr"

        lower = raw_line.lower()
        _pending_persist = False
        with self.lock:
            self.log_seq += 1
            self.logs.append({
                "id": self.log_seq,
                "ts": time.strftime("%H:%M:%S"),
                "level": level,
                "text": raw_line,
            })
            # O(1) account lookup via regex match
            matched_acc = None
            matched_exact = False
            for m in UID_TOKEN_RE.finditer(raw_line):
                tok = m.group(1) or m.group(2)
                if tok in self.uid_index:
                    matched_acc = self.uid_index[tok]
                    matched_exact = True
                    break
                if len(tok) >= 4 and tok[-4:] in self.tail_index:
                    matched_acc = self.tail_index[tok[-4:]]
                    break

            if matched_acc is not None:
                _deleted = False
                # RULE: jis ID me MajorLogin failed aaye use DIRECT DELETE
                # (list + file se, bot task dead_uids se band).
                if matched_exact and "MAJOR_LOGIN_FAILED" in raw_line:
                    _uid = matched_acc["uid"]
                    # 3 baar lagatar MajorLogin fail (beech me JOINED success par
                    # count reset hota hai — neeche dekho) — tabhi permanent ban:
                    # pool + file se delete, banned_uids.json me save, aur future
                    # adds par direct SKIP (count nahi hoga).
                    self.major_login_fails[_uid] = self.major_login_fails.get(_uid, 0) + 1
                    if self.major_login_fails[_uid] >= 3:
                        if self.state is not None:
                            try:
                                self.state.dead_uids.add(_uid)
                            except Exception:
                                pass
                        self.accounts = [a for a in self.accounts if a["uid"] != _uid]
                        self._rebuild_indices()
                        # accounts.json rewrite lock ke BAHAR hoga (neeche) —
                        # andar file IO rakhne se status/UI atak jata tha.
                        _pending_persist = True
                        self.major_login_fails.pop(_uid, None)
                        self._mark_banned([_uid])
                        _deleted = True
                        matched_acc = None
                if not _deleted and matched_acc is not None:
                    prev_status = matched_acc["status"]
                    # Sirf asli ban phrases — bare "ban"/"403" substring numbers
                    # (match_id, orderId) me bhi aata tha aur galat BANNED hota tha.
                    if any(k in lower for k in ("banned", "suspended", "account blocked", "blocked account")):
                        matched_acc["status"] = "banned"
                    elif "not joined" in lower or "session ends" in lower:
                        if matched_acc["status"] != "banned":
                            matched_acc["status"] = "off"
                    elif "joined" in lower or "udp" in lower or "ping" in lower:
                        # Sirf asli JOINED lines par count badhao (header wali
                        # summary "joined" se pehle galat count hota tha).
                        if "JOINED" in raw_line:
                            matched_acc["joined"] += 1
                            self.major_login_fails.pop(matched_acc["uid"], None)
                        matched_acc["status"] = "in_match"
                    elif any(k in lower for k in ("disconnect", "stopped", "timeout", "failed", "match finished")):
                        if matched_acc["status"] != "banned":
                            matched_acc["status"] = "off"
                    if matched_acc["status"] != prev_status:
                        self.accounts_rev += 1

        if _pending_persist:
            try:
                with self.lock:
                    _snapshot = [dict(a) for a in self.accounts]
                _remaining = []
                for a in _snapshot:
                    _row = {"uid": a["uid"], "password": a["password"]}
                    for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
                        if a.get(_k):
                            _row[_k] = a[_k]
                    if a.get("honour_score") is not None:
                        _row["honour_score"] = a["honour_score"]
                    _remaining.append(_row)
                _tmp = self.accounts_path + ".tmp"
                with open(_tmp, "w", encoding="utf-8") as _f:
                    json.dump(_remaining, _f, indent=2)
                os.replace(_tmp, self.accounts_path)
            except Exception:
                pass

    def purge_banned_accounts(self):
        """Pool se saare banned-status wale + banned_uids.json wale IDs hatao
        (memory + file dono se). Return count."""
        with self.lock:
            banned_now = {str(a["uid"]) for a in self.accounts if a.get("status") == "banned"}
            in_list = banned_now | set(self.banned_uids)
            removed = [a for a in self.accounts if str(a["uid"]) in in_list]
            if not removed:
                return 0
            self.accounts = [a for a in self.accounts if str(a["uid"]) not in in_list]
            self._rebuild_indices()
            try:
                remaining = []
                for a in self.accounts:
                    row = {"uid": a["uid"], "password": a["password"]}
                    for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
                        if a.get(_k):
                            row[_k] = a[_k]
                    if a.get("honour_score") is not None:
                        row["honour_score"] = a["honour_score"]
                    remaining.append(row)
                with open(self.accounts_path, "w", encoding="utf-8") as f:
                    json.dump(remaining, f, indent=2)
            except Exception:
                pass
            self._mark_banned([str(a["uid"]) for a in removed])
            if self.state is not None:
                try:
                    self.state.dead_uids.update(str(a["uid"]) for a in removed)
                except Exception:
                    pass
        self.push_log(f"[i] Banned purge: {len(removed)} IDs pool+file se hata diye")
        return len(removed)

    def get_logs(self, since: int = 0):
        with self.lock:
            items = [x for x in self.logs if x["id"] > since]
            if len(items) > 150:
                items = items[-150:]
            return {"logs": items, "next": self.log_seq}

    def set_accounts(self, entries: list[dict]):
        # MERGE mode: nayi file upload karne par purani IDs NAHI hattengi.
        # Jo UID pehle se hai (same UID+PASS ya alag pass) wo skip hoga,
        # sirf naye UID add honge — jitna add karoge utna badhega.
        with self.lock:
            existing = [dict(a) for a in self.accounts]
        seen_uids = set()
        merged = []
        for a in existing:
            uid = str(a.get("uid") or "").strip()
            if not uid or uid in seen_uids:
                continue
            seen_uids.add(uid)
            if not a.get("password"):
                continue
            row = {"uid": uid, "password": a["password"]}
            for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
                if a.get(_k):
                    row[_k] = a[_k]
            if a.get("honour_score") is not None:
                row["honour_score"] = a["honour_score"]
            merged.append(row)

        added = 0
        skipped = 0
        skipped_banned = 0
        added_uids = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            uid = str(
                entry.get("uid")
                or entry.get("user")
                or entry.get("login_uid")
                or entry.get("game_uid")
                or ""
            ).strip()
            pwd = str(entry.get("password") or entry.get("pass") or "").strip()
            if not uid or not pwd:
                continue
            if uid in seen_uids:
                skipped += 1
                continue  # duplicate UID -> skip, purani entry rahegi
            if uid in self.banned_uids:
                skipped_banned += 1
                continue  # SKIP BAN ACCOUNT — pehle ban/blacklist par delete hua tha
            seen_uids.add(uid)
            row = {"uid": uid, "password": pwd}
            for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
                if entry.get(_k):
                    row[_k] = str(entry[_k]).strip()
            if entry.get("honour_score") is not None:
                try:
                    row["honour_score"] = int(entry["honour_score"])
                except Exception:
                    pass
            if not row.get("ingame_uid") and row.get("game_uid"):
                row["ingame_uid"] = row["game_uid"]
            elif not row.get("ingame_uid") and row.get("account_id"):
                row["ingame_uid"] = row["account_id"]
            if not row.get("ingame_name") and row.get("nickname"):
                row["ingame_name"] = row["nickname"]
            merged.append(row)
            added += 1
            added_uids.append(uid)

        with open(self.accounts_path, "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2)
        old_by_uid = {a["uid"]: a for a in existing}
        with self.lock:
            self.accounts = []
            for a in merged:
                old = old_by_uid.get(a["uid"])
                self.accounts.append({
                    "uid": a["uid"],
                    "password": a["password"],
                    "ingame_name": a.get("ingame_name", ""),
                    "ingame_uid": a.get("ingame_uid", ""),
                    "honour_score": a.get("honour_score"),
                    "region": a.get("region", ""),
                    "game_uid": a.get("game_uid", ""),
                    "account_id": a.get("account_id", ""),
                    "nickname": a.get("nickname", ""),
                    "status": old["status"] if old else ("in_match" if self.running else "available"),
                    "joined": old["joined"] if old else 0,
                })
            self._rebuild_indices()

        for _u in added_uids:
            self.major_login_fails.pop(_u, None)

        if skipped_banned:
            self.push_log(f"[!] SKIP BAN ACCOUNT: {skipped_banned} banned accounts skip kiye (wapas add nahi honge)")

        # Run ke beech me nayi IDs add huin to unke bot tasks abhi chala do
        # (restart ki zarurat nahi) aur in-game slots badha do.
        if added_uids and self.running and self.loop is not None \
                and self.raw_match_start is not None and self.state is not None:
            pos = {a["uid"]: i for i, a in enumerate(self.accounts, 1)}
            spawn_list = [(pos[u], len(self.accounts),
                           {"uid": u, "password": self.uid_index[u]["password"]})
                          for u in added_uids if u in self.uid_index]
            if spawn_list:
                self.state.max += len(spawn_list)
                _loop = self.loop
                _raw = self.raw_match_start
                _st = self.state
                _delay = self.rejoin_delay
                _life = self.lifetime

                def _spawn(items=spawn_list, raw_ref=_raw, st_ref=_st,
                           dly=_delay, lf=_life):
                    for _idx, _tot, _acc in items:
                        _t = asyncio.create_task(bulk_app.run_account(
                            idx=_idx, total=_tot, uid=_acc["uid"],
                            pwd=_acc["password"], raw_match_start=raw_ref,
                            rejoin_delay=dly, state=st_ref, lifetime=lf))
                        self.extra_tasks.add(_t)
                        self.account_tasks[_acc["uid"]] = _t
                        _t.add_done_callback(lambda done, _u=_acc["uid"]: (self.extra_tasks.discard(done), self.account_tasks.pop(_u, None)))

                try:
                    _loop.call_soon_threadsafe(_spawn)
                except Exception:
                    pass
        # Upload ke baad naye accounts ka JWT auto-check (background):
        # token dene wale rahenge, na dene wale delete + future SKIP.
        if added_uids:
            threading.Thread(target=self._jwt_validate_background,
                             args=(list(added_uids),), daemon=True).start()
        return {"added": added, "skipped": skipped, "skipped_banned": skipped_banned, "total": len(merged)}

    JWT_API_URL = "https://ff-jwt-api.lovable.app/api/public/token"

    def _jwt_api_ok(self, uid, pwd):
        # True = API ne JWT token diya (account rakho),
        # False = token nahi mila (NO_TOKEN/TOKEN_GRANT fail — account DELETE),
        # None = network/5xx error (account rakho, agli baar phir check hoga).
        url = self.JWT_API_URL + "?" + urllib.parse.urlencode({"uid": str(uid), "password": str(pwd)})
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=25) as r:
                    body = r.read().decode("utf-8", errors="ignore")
                    if r.status != 200:
                        return None
                    try:
                        j = json.loads(body)
                    except Exception:
                        return "eyJ" in body
                    if isinstance(j, dict):
                        if j.get("success") is False or j.get("error"):
                            return False
                        for _k in ("token", "jwt", "access_token", "accessToken"):
                            if j.get(_k):
                                return True
                        return bool(j.get("success")) or ("eyJ" in body)
                    return True
            except urllib.error.HTTPError as e:
                _body = ""
                try:
                    _body = e.read().decode("utf-8", errors="ignore")
                except Exception:
                    pass
                _err = ""
                try:
                    _err = str(json.loads(_body).get("error") or "")
                except Exception:
                    pass
                if e.code == 400 or _err in ("NO_TOKEN_IN_RESPONSE", "TOKEN_GRANT_FAILED"):
                    return False
                if e.code in (429, 500, 502, 503, 504):
                    time.sleep(min(2 * (2 ** attempt), 10))
                    continue
                return None
            except Exception:
                time.sleep(min(2 * (2 ** attempt), 10))
        return None

    def _delete_bad_uids(self, uids):
        """Token na dene wale accounts: dead_uids + permanent banned list me
        daalo (future adds par SKIP), phir pool+file se purge karo."""
        bad = [str(u) for u in (uids or []) if u]
        if not bad:
            return 0
        with self.lock:
            if self.state is not None:
                try:
                    self.state.dead_uids.update(bad)
                except Exception:
                    pass
            self._mark_banned(bad)
        return self.purge_banned_accounts()

    def _jwt_validate_background(self, uids):
        """Upload ke baad naye accounts ko JWT API se check karo — token na
        dene walon ko delete + permanent skip list me daal do. Run ke beech
        me bhi chal sakta hai (bot tasks dead_uids se ruk jayenge)."""
        try:
            with self.lock:
                todo = [(u, self.uid_index[u]["password"]) for u in uids if u in self.uid_index]
            if not todo:
                return
            self.push_log(f"[i] JWT auto-check (upload ke baad): {len(todo)} naye accounts check ho rahe hain")
            bad = []
            with ThreadPoolExecutor(max_workers=5) as ex:
                futs = {ex.submit(self._jwt_api_ok, u, p): u for u, p in todo}
                for fut in as_completed(futs):
                    try:
                        _r = fut.result()
                    except Exception:
                        _r = None
                    if _r is False:
                        bad.append(futs[fut])
            if bad:
                deleted = self._delete_bad_uids(bad)
                self.push_log(f"[!] JWT auto-check: token na dene wale {len(bad)} accounts delete ({deleted} removed, future me SKIP)")
        except Exception:
            pass

    def start_blacklist_scan(self, threads=10):
        try:
            threads = int(threads)
        except Exception:
            threads = 10
        threads = max(1, min(50, threads))
        with self.lock:
            if self.blacklist_scan.get("running"):
                return False, "JWT check pehle se chal raha hai"
            targets = []
            for a in self.accounts:
                if a.get("uid") and a.get("password"):
                    targets.append((a["uid"], a["password"]))
            self.blacklist_scan = {"running": True, "checked": 0, "total": len(targets), "found": 0, "deleted": 0, "done": False, "error": None, "threads": threads, "errors": 0}
        if not targets:
            with self.lock:
                self.blacklist_scan.update({"running": False, "done": True})
            return False, "Pool me koi account nahi hai JWT check ke liye"
        threading.Thread(target=self._blacklist_scan_worker, args=(targets, threads), daemon=True).start()
        return True, f"JWT check started ({len(targets)} accounts uid+password API par, {threads} threads) — token na dene wale DELETE honge"

    def _blacklist_scan_worker(self, targets, threads=10):
        self.push_log(f"[i] JWT CHECK started: {len(targets)} accounts (uid+password API), {threads} threads — token nahi mila to DELETE")
        found_uids = []
        try:
            with ThreadPoolExecutor(max_workers=threads) as ex:
                futs = {ex.submit(self._jwt_api_ok, u, p): u for u, p in targets}
                for fut in as_completed(futs):
                    u = futs[fut]
                    try:
                        _r = fut.result()
                    except Exception:
                        _r = None
                    if _r is False:
                        found_uids.append(u)
                        with self.lock:
                            self.blacklist_scan["found"] = len(found_uids)
                    elif _r is None:
                        with self.lock:
                            self.blacklist_scan["errors"] = self.blacklist_scan.get("errors", 0) + 1
                    with self.lock:
                        self.blacklist_scan["checked"] += 1
        except Exception as exc:
            with self.lock:
                self.blacklist_scan["error"] = str(exc)[:120]
        deleted = self._delete_bad_uids(found_uids) if found_uids else 0
        with self.lock:
            self.blacklist_scan.update({"running": False, "done": True, "deleted": deleted, "found": len(found_uids)})
        self.push_log(f"[+] JWT CHECK done: checked {len(targets)} · token-nahi-mila {len(found_uids)} · deleted {deleted} (future me SKIP)")

    def start_account(self, uid, cfg=None):
        uid = str(uid or "").strip()
        with self.lock:
            acc = self.uid_index.get(uid)
            if acc is None:
                return False, "Ye ID list me nahi hai"
            if acc.get("status") == "banned":
                return False, "Ye ID banned hai — nahi chalegi"
            existing = self.account_tasks.get(uid)
            if existing is not None and not existing.done():
                return False, "Ye ID pehle se game me hai"
            running = self.running
            loop = self.loop
            raw = self.raw_match_start
            state = self.state
            pwd = acc["password"]
            idx = next((i for i, a in enumerate(self.accounts, 1) if a["uid"] == uid), len(self.accounts))
            tot = len(self.accounts)
        if not running:
            cfg2 = dict(cfg or {})
            cfg2["selected_uids"] = [uid]
            return self.start(cfg2)
        if loop is None or raw is None or state is None:
            return False, "Launcher taiyaar nahi hai — pehle START MATCH dabao"
        try:
            state.max += 1
        except Exception:
            pass
        with self.lock:
            if uid in self.uid_index:
                self.uid_index[uid]["status"] = "in_match"
                self.accounts_rev += 1

        def _spawn_one():
            t = asyncio.create_task(bulk_app.run_account(
                idx=idx, total=tot, uid=uid, pwd=pwd,
                raw_match_start=raw, rejoin_delay=self.rejoin_delay,
                state=state, lifetime=self.lifetime))
            self.account_tasks[uid] = t
            t.add_done_callback(lambda done: self.account_tasks.pop(uid, None))

        try:
            loop.call_soon_threadsafe(_spawn_one)
        except Exception as e:
            return False, f"Start nahi hua: {e}"
        return True, f"{uid} START ho rahi hai"

    def stop_account(self, uid):
        uid = str(uid or "").strip()
        with self.lock:
            acc = self.uid_index.get(uid)
            if acc is None:
                return False, "Ye ID list me nahi hai"
            task = self.account_tasks.get(uid)
            loop = self.loop
        if task is None or task.done():
            return False, "Ye ID abhi chal nahi rahi"
        if loop is None or loop.is_closed():
            return False, "Launcher band hai"
        try:
            loop.call_soon_threadsafe(task.cancel)
        except Exception as e:
            return False, f"Stop nahi hua: {e}"
        with self.lock:
            if uid in self.uid_index:
                self.uid_index[uid]["status"] = "available"
                self.accounts_rev += 1
        return True, f"{uid} END ho rahi hai"

    def clear_all_accounts(self):
        with self.lock:
            uids = [a["uid"] for a in self.accounts]
        if self.state is not None:
            try:
                self.state.dead_uids.update(uids)
            except Exception:
                pass
        with self.lock:
            self.accounts = []
            self._rebuild_indices()
            try:
                with open(self.accounts_path, "w", encoding="utf-8") as _f:
                    json.dump([], _f)
            except Exception:
                pass
        self.push_log("[!] DELETE ALL: saari IDs hata di gayin")
        return len(uids)

    def maps_payload(self):
        prog = {}
        prog_path = os.path.join(BASE_DIR, "maps_progress.json")
        try:
            if os.path.exists(prog_path):
                with open(prog_path, encoding="utf-8-sig") as f:
                    prog = json.load(f)
        except Exception:
            prog = {}
        maps = prog.get("maps") or list(MAPS_FALLBACK)
        per_uid = prog.get("per_uid_success") or {}
        completed = int(prog.get("completed_maps") or 0)
        with self.lock:
            accs = [dict(a) for a in self.accounts]
        acc_map = {a["uid"]: a for a in accs}
        bots = []
        for uid in set(per_uid.keys()) | set(acc_map.keys()):
            arr = per_uid.get(uid) or []
            a = acc_map.get(uid) or {}
            bots.append({
                "uid": uid,
                "name": a.get("ingame_name") or a.get("nickname") or "",
                "game_uid": a.get("ingame_uid") or a.get("game_uid") or a.get("account_id") or "",
                "success": sum(1 for x in arr if x),
                "total_maps": len(maps),
                "results": list(arr),
                "qualified": bool(maps) and len(arr) >= len(maps) and all(arr[:len(maps)]),
            })
        bots.sort(key=lambda b: (not b["qualified"], -b["success"], b["name"] or b["uid"]))
        per_map = [sum(1 for arr in per_uid.values() if i < len(arr) and arr[i]) for i in range(len(maps))]
        st = self.get_status()
        return {
            "maps": maps,
            "completed_maps": completed,
            "total_bots": len(bots),
            "qualified_count": sum(1 for b in bots if b["qualified"]),
            "per_map": per_map,
            "bots": bots,
            "main_status": {
                "running": st.get("running"), "joined": st.get("joined"),
                "pending": st.get("pending"), "total": st.get("account_count"),
                "map_code": st.get("map_code"), "counts": st.get("id_counts"),
            },
            "runner_running": len(find_runner_pids()) > 0,
        }

    def qualified_entries(self):
        p = os.path.join(BASE_DIR, "20MATCHES_IDS.json")
        try:
            if os.path.exists(p):
                with open(p, encoding="utf-8-sig") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data
        except Exception:
            pass
        payload = self.maps_payload()
        q_uids = {b["uid"] for b in payload["bots"] if b["qualified"]}
        with self.lock:
            out = []
            for a in self.accounts:
                if a["uid"] in q_uids:
                    row = {"uid": a["uid"], "password": a["password"]}
                    for _k in ("ingame_name", "ingame_uid", "region", "game_uid", "account_id", "nickname"):
                        if a.get(_k):
                            row[_k] = a[_k]
                    out.append(row)
            return out

    def start_maps_runner(self):
        pids = find_runner_pids()
        if pids:
            return False, f"Maps runner pehle se chal raha hai (PID {pids[0]})"
        with self.lock:
            running = self.running
        if running:
            return False, "Main server par bots already chal rahe hain — runner active lagta hai"
        runner_path = os.path.join(BASE_DIR, "runner.py")
        if not os.path.exists(runner_path):
            return False, "runner.py nahi mila (project folder me hona chahiye)"
        try:
            log_fh = open(os.path.join(BASE_DIR, "maps_run.log"), "a", encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, runner_path], cwd=BASE_DIR,
                stdout=log_fh, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            try:
                with open(os.path.join(BASE_DIR, "maps_runner.pid"), "w", encoding="utf-8") as f:
                    f.write(str(proc.pid))
            except Exception:
                pass
            _runner_pid_cache["at"] = 0.0
            return True, f"Maps runner start ho gaya (PID {proc.pid})"
        except Exception as e:
            return False, f"Start fail: {e}"

    def stop_maps_runner(self):
        killed = []
        for pid in find_runner_pids():
            try:
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, timeout=15)
                killed.append(pid)
            except Exception:
                pass
        _runner_pid_cache["at"] = 0.0
        return killed

    def get_accounts_safe(self):
        with self.lock:
            return {
                "rev": self.accounts_rev,
                "accounts": [
                    {
                        "uid": a["uid"],
                        "status": a["status"],
                        "joined": a["joined"],
                        "ingame_name": a.get("ingame_name", ""),
                        "ingame_uid": a.get("ingame_uid", ""),
                        "honour_score": a.get("honour_score"),
                        "region": a.get("region", ""),
                    }
                    for a in self.accounts
                ],
            }

    def get_status(self):
        with self.lock:
            joined = self.state.joined if self.state else 0
            pending = self.state.pending if self.state else 0
            attempts = self.state.attempts if self.state else 0
            max_m = self.state.max if self.state else self.max_matches
            elapsed = (time.time() - self.started_at) if (self.running and self.started_at) else 0.0
            counts = {"available": 0, "in_match": 0, "off": 0, "banned": 0}
            low_honour = 0
            for a in self.accounts:
                st = a.get("status", "available")
                counts[st] = counts.get(st, 0) + 1
                hs = a.get("honour_score")
                if isinstance(hs, int) and hs < 90:
                    low_honour += 1
            return {
                "running": self.running,
                "env": self.env_name,
                "uvloop": HAS_UVLOOP,
                "accounts_rev": self.accounts_rev,
                "joined": joined,
                "pending": pending,
                "attempts": attempts,
                "max_matches": max_m,
                "rejoin_delay": self.rejoin_delay,
                "lifetime": self.lifetime,
                "map_code": self.map_code,
                "elapsed": round(elapsed, 1),
                "account_count": len(self.accounts),
                "low_honour_count": low_honour,
                "likes_ok": int(getattr(bulk_app, "LIKE_STATS", {}).get("ok", 0)),
                "likes_fail": int(getattr(bulk_app, "LIKE_STATS", {}).get("fail", 0)),
                "blacklist_scan": dict(self.blacklist_scan),
                "id_counts": counts,
                "last_error": self.last_error,
            }

    def start(self, cfg: dict):
        with self.lock:
            if self.running:
                return False, "Launcher is already running."
            map_code = str(cfg.get("map_code", "") or "").strip()
            if map_code.startswith("#"):
                map_code = map_code[1:].strip()
            rejoin_delay = float(cfg.get("rejoin_delay", 3.0) or 3.0)
            max_matches = int(cfg.get("max_matches", 600) or 600)
            lifetime = float(cfg.get("lifetime", constants.MATCH_LIFETIME) or constants.MATCH_LIFETIME)
            selected_uids = set(cfg.get("selected_uids") or [])

            if not self.accounts:
                return False, "No accounts loaded. Upload accounts.json first."

            if selected_uids:
                accounts_copy = [dict(a) for a in self.accounts if a["uid"] in selected_uids and a["status"] != "banned"]
            else:
                accounts_copy = [dict(a) for a in self.accounts if a["status"] != "banned"]

            if not accounts_copy:
                return False, "No eligible/selected IDs available."

            # Har selected ID ko kam se kam 1 join slot mile — Repeat
            # ki value IDs se kam ho to bhi sab IDs game me jayengi.
            max_matches = max(max_matches, len(accounts_copy))

            active_uids = {x["uid"] for x in accounts_copy}
            for a in self.accounts:
                if a["uid"] in active_uids:
                    a["status"] = "in_match"
                elif a["status"] == "available":
                    a["status"] = "off"
            self.accounts_rev += 1

            self.map_code = map_code or "#FREEFIRE58AE288D9791AED7096EEF7F8F714C8FQ905"
            self.rejoin_delay = max(0.5, rejoin_delay)
            self.max_matches = max(1, max_matches)
            self.lifetime = max(10.0, lifetime)
            self.last_error = None
            self.running = True
            self.started_at = time.time()
            self.state = bulk_app.GlobalState(self.max_matches)
            self.extra_tasks = set()
            self.account_tasks = {}

        def runner():
            loop = uvloop.new_event_loop() if HAS_UVLOOP else asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            with self.lock:
                self.loop = loop

            async def run_wrapped():
                try:
                    raw = bulk_app.phase1_build_match_start(self.map_code)
                    self.raw_match_start = raw
                    tasks = []
                    for i, acc in enumerate(accounts_copy, 1):
                        _t = asyncio.create_task(
                            bulk_app.run_account(
                                idx=i,
                                total=len(accounts_copy),
                                uid=acc["uid"],
                                pwd=acc["password"],
                                raw_match_start=raw,
                                rejoin_delay=self.rejoin_delay,
                                state=self.state,
                                lifetime=self.lifetime,
                            )
                        )
                        self.account_tasks[acc["uid"]] = _t
                        _t.add_done_callback(lambda done, u=acc["uid"]: self.account_tasks.pop(u, None))
                        tasks.append(_t)
                    with self.lock:
                        self.task = asyncio.gather(*tasks, return_exceptions=True)
                    await self.task
                except asyncio.CancelledError:
                    self.push_log("[i] Launcher stopped by user.")
                except Exception as exc:
                    with self.lock:
                        self.last_error = str(exc)
                    self.push_log(f"[-] Launcher error: {exc}")
                finally:
                    with self.lock:
                        self.running = False
                        self.task = None
                        self.loop = None
                        self.raw_match_start = None
                        for a in self.accounts:
                            if a["status"] in ("in_match", "off"):
                                a["status"] = "available"
                        self.accounts_rev += 1

            try:
                loop.run_until_complete(run_wrapped())
            finally:
                loop.close()

        self.thread = threading.Thread(target=runner, daemon=True)
        self.thread.start()
        # Naya run = naya count: dusre map par 0 se; 0E97 map par change-point
        # wala base (2624 purane + 68 naye) se aage badhega.
        try:
            bulk_app.LIKE_STATS["ok"] = bulk_app.LIKE_BASE if "0E97C65E" in str(map_code).upper() else 0
            bulk_app.LIKE_STATS["fail"] = 0
            bulk_app._save_like_stats(force=True)
        except Exception:
            pass
        self.push_log(f"[i] Counters reset — naya run starting se (Likes={bulk_app.LIKE_STATS.get('ok', 0)})")
        return True, f"Started {len(accounts_copy)} ID(s)"

    def stop(self):
        with self.lock:
            if not self.running:
                return False, "Launcher is not running."
            loop = self.loop
            task = self.task
            state = self.state

        if state is not None and loop and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(state.stop.set)
            except Exception:
                pass
        if task is not None and loop and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(task.cancel)
            except Exception:
                pass
        if self.extra_tasks and loop and not loop.is_closed():
            for _t in list(self.extra_tasks):
                try:
                    loop.call_soon_threadsafe(_t.cancel)
                except Exception:
                    pass
        self.push_log("[!] Stop signal sent to all active tasks.")
        return True, "Stopping"


MAPS_FALLBACK = [
    '#V28H3O', '#Q34J04', '#Q41H52',
    '#FREEFIRE3CD53102DB4B27F23D0FAE2844A39493Q984',
    '#FREEFIRE4A078345D010C601F7788604282A618AQ563',
    '#FREEFIRE9B4131333B507C452EBB17CF7A2DDF7EQ690',
    '#R10X6J', '#FREEFIREB441393469BE6D6C63B5DB3676B41A4BQ905',
    '#8N47J5', '#U17B5F', '#R05E7X', '#R10R7H', '#6E11B0', '#W88H77', '#8B72T5',
    '#FREEFIRE27E3D547D47F10A30F04D60159A29021Q916',
    '#FREEFIRE84B27E9591F88D619689DCB722C6B843Q726',
    '#FREEFIREB10BC19243273FE9F9065DAA7B9F0860Q340',
    '#Z82D12', '#3C71J7',
    '#FREEFIRED4F911C20977B3B305BF51AA0CF182EAQ727',
    '#8C02R1', '#Z06H2A', '#Z27S32', '#R28E61', '#W08M3H', '#Y29I8T',
    '#FREEFIRE0B5BF99F7DF08DE0A8A39306F2101F41Q374',
    '#PEAKRA', '#LASTBR', '#DIGXUP', '#6A58G2', '#GUNPRO', '#R06Z1H',
    '#FREEFIRE09ED9B8577F7CF004FCC8BC5448194F3Q524',
]
_runner_pid_cache = {"at": 0.0, "pids": []}


def find_runner_pids():
    now = time.time()
    if now - _runner_pid_cache["at"] < 5:
        return list(_runner_pid_cache["pids"])
    pids = []
    try:
        cmd = ("Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | "
               "Where-Object { $_.CommandLine -like '*run_maps.py*' -or $_.CommandLine -like '*CRAFTLAND_WEB*runner.py*' -or $_.CommandLine -like '*CRAFTLAND_MAPS_WEB*runner.py*' } | "
               "Select-Object -ExpandProperty ProcessId")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                             capture_output=True, text=True, timeout=20)
        for line in (out.stdout or "").splitlines():
            line = line.strip()
            if line.isdigit():
                pids.append(int(line))
    except Exception:
        pass
    _runner_pid_cache["at"] = now
    _runner_pid_cache["pids"] = pids
    return pids


CONTROLLER = LauncherController()


class UIHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, code: int, data: dict):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _is_authed(self) -> bool:
        token = self.headers.get("X-Auth-Token", "")
        return token in ACTIVE_TOKENS

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            index_path = os.path.join(BASE_DIR, "index.html")
            if not os.path.exists(index_path):
                self.send_error(404, "index.html not found")
                return
            with open(index_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if parsed.path == "/maps":
            maps_path = os.path.join(BASE_DIR, "maps.html")
            if not os.path.exists(maps_path):
                self.send_error(404, "maps.html not found")
                return
            with open(maps_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if not self._is_authed():
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return

        if parsed.path == "/api/status":
            self._send_json(200, CONTROLLER.get_status())
        elif parsed.path == "/api/accounts":
            self._send_json(200, CONTROLLER.get_accounts_safe())
        elif parsed.path == "/api/logs":
            qs = urllib.parse.parse_qs(parsed.query)
            since = int((qs.get("since") or ["0"])[0])
            self._send_json(200, CONTROLLER.get_logs(since))
        elif parsed.path == "/api/progress":
            self._send_json(200, CONTROLLER.maps_payload())
        elif parsed.path == "/api/qualified":
            self._send_json(200, {"entries": CONTROLLER.qualified_entries()})
        else:
            self.send_error(404, "Not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json()
        except Exception as e:
            self._send_json(400, {"ok": False, "error": f"Invalid JSON: {e}"})
            return

        if parsed.path == "/api/login":
            u = str(body.get("username", "")).strip()
            p = str(body.get("password", "")).strip()
            if u == AUTH_USER and p == AUTH_PASS:
                tok = secrets.token_hex(24)
                ACTIVE_TOKENS.add(tok)
                self._send_json(200, {"ok": True, "token": tok, "username": u})
            else:
                self._send_json(401, {"ok": False, "error": "Invalid username or password"})
            return

        if parsed.path == "/api/logout":
            tok = self.headers.get("X-Auth-Token", "")
            ACTIVE_TOKENS.discard(tok)
            self._send_json(200, {"ok": True})
            return

        if not self._is_authed():
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return

        if parsed.path == "/api/accounts":
            entries = normalize_account_entries(body)
            if not isinstance(entries, list):
                self._send_json(400, {"ok": False, "error": "Expected a list of accounts"})
                return
            result = CONTROLLER.set_accounts(entries)
            res = CONTROLLER.get_accounts_safe()
            res["ok"] = True
            res["added"] = result["added"]
            res["skipped_duplicates"] = result["skipped"]
            res["skipped_banned"] = result.get("skipped_banned", 0)
            res["count"] = result["total"]
            self._send_json(200, res)
        elif parsed.path == "/api/upload-accounts":
            entries = normalize_account_entries(body)
            if not isinstance(entries, list):
                self._send_json(400, {"ok": False, "message": "Expected a list of accounts"})
            else:
                result = CONTROLLER.set_accounts(entries)
                self._send_json(200, {"ok": True, "added": result["added"], "skipped_duplicates": result["skipped"], "skipped_banned": result.get("skipped_banned", 0), "count": result["total"]})
        elif parsed.path == "/api/workshop-like":
            code = str(body.get("map_code") or body.get("code") or "").strip()
            if not code:
                self._send_json(400, {"ok": False, "message": "Map code daalo pehle (map_code)"})
                return
            try:
                limit = int(body.get("limit") or body.get("count") or 20)
            except Exception:
                limit = 20
            limit = max(1, min(200, limit))
            want_uids = body.get("uids") if isinstance(body.get("uids"), list) else None
            with CONTROLLER.lock:
                pool = [dict(a) for a in CONTROLLER.accounts]
            if want_uids:
                wset = {str(u) for u in want_uids}
                targets = [a for a in pool if str(a.get("uid")) in wset][:limit]
            else:
                targets = pool[:limit]
            if not targets:
                self._send_json(400, {"ok": False, "message": "Pool me koi account nahi hai like ke liye"})
                return

            def _like_worker(tlist=targets, map_code=code):
                ok_n = fail_n = 0
                CONTROLLER.push_log(f"==== WORKSHOP LIKE start · code={map_code} · accounts={len(tlist)} ====")
                for acc in tlist:
                    _uid = str(acc.get("uid") or "")
                    try:
                        _sess = game_protocol.login(_uid, str(acc.get("password") or ""))
                        _res = game_protocol.send_workshop_like(_sess["jwt"], map_code)
                        ok_n += 1
                        CONTROLLER.push_log(f"[+] WorkshopLike OK uid={_uid} fields={_res.get('fields')}")
                    except Exception as _e:
                        fail_n += 1
                        CONTROLLER.push_log(f"[-] WorkshopLike FAIL uid={_uid}: {str(_e)[:140]}")
                    time.sleep(0.5)
                CONTROLLER.push_log(f"[i] WorkshopLike done · OK={ok_n} FAIL={fail_n} · code={map_code}")

            threading.Thread(target=_like_worker, daemon=True).start()
            self._send_json(200, {"ok": True, "started": True, "count": len(targets),
                                   "message": f"Workshop LIKE start — {len(targets)} accounts se like jayega, progress live logs me dekho"})
        elif parsed.path == "/api/control/start":
            ok_flag, msg = CONTROLLER.start_maps_runner()
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg})
        elif parsed.path == "/api/control/stop":
            killed = CONTROLLER.stop_maps_runner()
            self._send_json(200, {"ok": True, "message": (f"Maps runner band kar diya (PID {killed})" if killed else "Koi maps runner chal nahi raha tha")})
        elif parsed.path == "/api/blacklist-scan":
            ok_flag, msg = CONTROLLER.start_blacklist_scan(body.get("threads", 10))
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg, "blacklist_scan": dict(CONTROLLER.blacklist_scan)})
        elif parsed.path == "/api/purge-banned":
            cnt = CONTROLLER.purge_banned_accounts()
            self._send_json(200, {"ok": True, "message": f"Banned purge: {cnt} IDs hata diye (pool + file dono se)", "count": cnt})
        elif parsed.path == "/api/delete-all":
            if CONTROLLER.running:
                CONTROLLER.stop()
                time.sleep(1.0)
            cnt = CONTROLLER.clear_all_accounts()
            self._send_json(200, {"ok": True, "message": f"Delete All: {cnt} IDs hata di gayin", "count": cnt})
        elif parsed.path == "/api/account/start":
            ok_flag, msg = CONTROLLER.start_account(str(body.get("uid", "")), body)
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg})
        elif parsed.path == "/api/account/stop":
            ok_flag, msg = CONTROLLER.stop_account(str(body.get("uid", "")))
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg})
        elif parsed.path == "/api/start":
            ok_flag, msg = CONTROLLER.start(body)
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg})
        elif parsed.path == "/api/stop":
            ok_flag, msg = CONTROLLER.stop()
            self._send_json(200 if ok_flag else 409, {"ok": ok_flag, "message": msg})
        else:
            self._send_json(404, {"ok": False, "error": "Unknown endpoint"})


def main():
    env = detect_environment()
    default_host = "0.0.0.0" if env in ("Linux VPS", "Termux") else "127.0.0.1"
    parser = argparse.ArgumentParser(description="Craftland Ultra Pro Web UI")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    sys.stdout = LogCapture(sys.stdout, CONTROLLER)
    sys.stderr = LogCapture(sys.stderr, CONTROLLER)

    server = ReusableThreadingHTTPServer((args.host, args.port), UIHandler)
    local_ip = get_local_ip()
    print(f"[+] Environment: {env} | uvloop: {'ON' if HAS_UVLOOP else 'OFF'}")
    print(f"[+] Login: {AUTH_USER} / {AUTH_PASS}")
    print(f"[+] Local URL:   http://127.0.0.1:{args.port}")
    if args.host == "0.0.0.0":
        print(f"[+] Network URL: http://{local_ip}:{args.port}")

    if not args.no_browser and env in ("Windows", "macOS", "Linux Desktop"):
        threading.Timer(0.6, lambda: webbrowser.open(f"http://127.0.0.1:{args.port}")).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[i] Shutting down UI server...")
        CONTROLLER.stop()
        server.shutdown()


if __name__ == "__main__":
    main()
