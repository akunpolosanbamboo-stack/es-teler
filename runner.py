import urllib.request, urllib.error, json, pathlib, time, sys, collections

BASE = 'http://127.0.0.1:8765'
ORIG = pathlib.Path(r'C:\Users\pc\Downloads\Telegram Desktop\CRAFTLAND_WEB\CRAFTLAND_WEB\CRAFTLAND_WEB\CRAFTLAND_WEB')
SRC = pathlib.Path(r'C:\Users\pc\Documents\Default Project\CRAFTLAND_WEB')
MAPS = [
    '#V28H3O',
    '#Q34J04',
    '#Q41H52',
    '#FREEFIRE3CD53102DB4B27F23D0FAE2844A39493Q984',
    '#FREEFIRE4A078345D010C601F7788604282A618AQ563',
    '#FREEFIRE9B4131333B507C452EBB17CF7A2DDF7EQ690',
    '#R10X6J',
    '#FREEFIREB441393469BE6D6C63B5DB3676B41A4BQ905',
    '#8N47J5',
    '#U17B5F',
    '#R05E7X',
    '#R10R7H',
    '#6E11B0',
    '#W88H77',
    '#8B72T5',
    '#FREEFIRE27E3D547D47F10A30F04D60159A29021Q916',
    '#FREEFIRE84B27E9591F88D619689DCB722C6B843Q726',
    '#FREEFIREB10BC19243273FE9F9065DAA7B9F0860Q340',
    '#Z82D12',
    '#3C71J7',
    '#FREEFIRED4F911C20977B3B305BF51AA0CF182EAQ727',
    '#8C02R1',
    '#Z06H2A',
    '#Z27S32',
    '#R28E61',
    '#W08M3H',
    '#Y29I8T',
    '#FREEFIRE0B5BF99F7DF08DE0A8A39306F2101F41Q374',
    '#PEAKRA',
    '#LASTBR',
    '#DIGXUP',
    '#6A58G2',
    '#GUNPRO',
    '#R06Z1H',
    '#FREEFIRE09ED9B8577F7CF004FCC8BC5448194F3Q524',
]
MATCH_TIME = 10
GAP_BETWEEN_MAPS = 12

TOK = None


def _login():
    global TOK
    _data = json.dumps({'username': 'admin', 'password': 'craftland123'}).encode()
    _r = urllib.request.Request(BASE + '/api/login', data=_data, method='POST',
                                headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(_r, timeout=20) as x:
        TOK = json.loads(x.read().decode('utf-8', errors='ignore'))['token']
    return TOK


def req(m, path, data=None, tok=None):
    global TOK
    for attempt in range(4):
        try:
            t = TOK or tok
            r = urllib.request.Request(BASE + path, method=m,
                data=json.dumps(data).encode() if data is not None else None,
                headers={'Content-Type': 'application/json', **({'X-Auth-Token': t} if t else {})})
            with urllib.request.urlopen(r, timeout=20) as x:
                return json.loads(x.read())
        except urllib.error.HTTPError as e:
            if e.code == 401 and attempt == 0:
                try:
                    _login()
                    continue
                except Exception:
                    pass
            try:
                return json.loads(e.read().decode('utf-8', errors='ignore'))
            except Exception:
                return {'ok': False, 'message': f'HTTP {e.code}'}
        except Exception:
            if attempt < 3:
                time.sleep(min(3 * (attempt + 1), 15))
                continue
            raise
    return {'ok': False, 'message': 'unreachable'}

def log(*a):
    print(*a, flush=True)

# --- map codes pre-validate (local build, no network) ---
sys.path.insert(0, str(ORIG))
try:
    from protocol import parse_map_code, build_match_start
    for code in MAPS:
        try:
            mid, craft = parse_map_code(code)
            raw = build_match_start(code)
            log(f'MAP OK {code} -> id={mid} craftland={craft} bytes={len(raw)}')
        except Exception as e:
            log(f'MAP INVALID {code}: {e}')
except Exception as e:
    log('protocol import fail (pre-validate skip):', e)

tok = None
for _try in range(36):
    try:
        tok = _login()
        break
    except Exception:
        time.sleep(5)
if not tok:
    raise RuntimeError('main server down hai — login nahi ho paya (runner start se pehle server chalu karo)')

def get_accounts():
    acc = req('GET', '/api/accounts', tok=tok)
    return {a['uid']: a for a in acc.get('accounts', [])}

def get_status():
    return req('GET', '/api/status', tok=tok)

def ensure_stopped():
    st = None
    for _wait in range(30):
        try:
            st = get_status()
            break
        except Exception:
            time.sleep(2)
    if st is None:
        return False
    if st.get('running'):
        try:
            req('POST', '/api/stop', {}, tok=tok)
        except Exception:
            pass
    t0 = time.time()
    while time.time() - t0 < 60:
        try:
            if not get_status().get('running'):
                return True
        except Exception:
            pass
        time.sleep(2)
    try:
        return not get_status().get('running')
    except Exception:
        return False

# initial entries snapshot (passwords ke saath, qualified file ke liye)
initial_entries = {}
try:
    for a in json.loads((ORIG / 'accounts.json').read_text(encoding='utf-8-sig')):
        initial_entries[str(a['uid'])] = a
except Exception as e:
    log('accounts file read fail:', e)

ensure_stopped()
accounts0 = {}
for _try in range(36):
    try:
        accounts0 = get_accounts()
        if accounts0:
            break
    except Exception:
        pass
    time.sleep(5)
targets = list(accounts0.keys())
if not targets and initial_entries:
    targets = list(initial_entries.keys())
log(f'TARGETS: {len(targets)} bots | maps: {len(MAPS)} | match_time={MATCH_TIME}s gap={GAP_BETWEEN_MAPS}s')
per_map_timeout = max(180, min(1200, len(targets)))
log(f'per-map timeout: {per_map_timeout}s')

progress_path = ORIG / 'maps_progress.json'
existing_progress = {}
completed0 = 0
try:
    if progress_path.exists():
        _pd = json.loads(progress_path.read_text(encoding='utf-8-sig'))
        if _pd.get('maps') == MAPS:
            existing_progress = _pd.get('per_uid_success') or {}
            completed0 = int(_pd.get('completed_maps') or 0)
except Exception:
    existing_progress = {}
    completed0 = 0
progress = {}
for u in targets:
    arr = list(existing_progress.get(u) or [])
    progress[u] = (arr + [False] * completed0)[:completed0]
for u, arr in existing_progress.items():
    if u not in progress:
        progress[u] = (list(arr) + [False] * completed0)[:completed0]
log(f'RESUME: pehle se completed maps={completed0} (progress file se), targets={len(targets)}')

for mi in range(completed0, len(MAPS)):
    code = MAPS[mi]
    ensure_stopped()
    baseline = {}
    for _try in range(24):
        try:
            acc_now = get_accounts()
            baseline = {u: acc_now.get(u, {}).get('joined', 0) for u in targets}
            break
        except Exception:
            time.sleep(5)
    if not baseline:
        log(f'map {mi+1} baseline fail (server down?) — map fail record karke aage badh raha hu')
        for u in targets:
            progress[u].append(False)
        try:
            progress_path.write_text(json.dumps({
                'maps': MAPS,
                'completed_maps': mi + 1,
                'per_uid_success': progress,
            }, indent=2), encoding='utf-8')
        except Exception:
            pass
        if mi < len(MAPS) - 1:
            time.sleep(GAP_BETWEEN_MAPS)
        continue
    try:
        res = req('POST', '/api/start', {
            'map_code': code, 'max_matches': max(len(targets), 1),
            'rejoin_delay': GAP_BETWEEN_MAPS, 'lifetime': MATCH_TIME,
            'selected_uids': targets}, tok=tok)
    except Exception as e:
        res = {'ok': False, 'message': f'start exception: {e}'}
    log(f'MAP {mi+1}/{len(MAPS)} {code} START -> {res}')
    success = set()
    t0 = time.time()
    while time.time() - t0 < per_map_timeout:
        time.sleep(5)
        try:
            acc_now = get_accounts()
        except Exception:
            continue
        for u in targets:
            if u not in success:
                cur = acc_now.get(u)
                if cur is not None and cur.get('joined', 0) > baseline.get(u, 0):
                    success.add(u)
        try:
            st = get_status()
        except Exception:
            continue
        if len(success) >= len(targets):
            break
        if not st.get('running') and time.time() - t0 > 20 and len(success) == 0:
            log(f'MAP {mi+1} launcher jaldi band ho gaya (start fail?) success=0')
            break
        if not st.get('running') and time.time() - t0 > 20 and len(success) < len(targets):
            # run khatam (error/cap) — jo success hai wahi record hoga
            break
    try:
        req('POST', '/api/stop', {}, tok=tok)
    except Exception:
        pass
    ensure_stopped()
    for u in targets:
        progress[u].append(u in success)
    try:
        progress_path.write_text(json.dumps({
            'maps': MAPS,
            'completed_maps': mi + 1,
            'per_uid_success': progress,
        }, indent=2), encoding='utf-8')
    except Exception:
        pass
    log(f'MAP {mi+1}/{len(MAPS)} {code} DONE success={len(success)}/{len(targets)} elapsed={time.time()-t0:.0f}s')
    if mi < len(MAPS) - 1:
        log(f'--- gap {GAP_BETWEEN_MAPS}s agle map se pehle ---')
        time.sleep(GAP_BETWEEN_MAPS)

qualified = [u for u in targets if len(progress[u]) == len(MAPS) and all(progress[u])]
out_entries = [initial_entries[u] for u in qualified if u in initial_entries]
for folder in (ORIG, SRC):
    try:
        (folder / '20MATCHES_IDS.json').write_text(json.dumps(out_entries, indent=2), encoding='utf-8')
    except Exception as e:
        log(f'write fail {folder}: {e}')
log(f'FINAL qualified(all {len(MAPS)} maps success): {len(qualified)}')
log(f'20MATCHES_IDS.json saved in {ORIG} and {SRC}')
