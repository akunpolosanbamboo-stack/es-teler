# NARUTO CRAFTLAND - ALL FIX ANTIBAN V3 (OS15 + MAX + Full Antiban)

## ALL FIXES APPLIED (100%)

### 1. OG Profile V2 - OS15 SG MAX (NEW CAPTURE 2026-12-19)
- Old: Android OS 11 Poco M2102J20SG, no field 108 GGRE -> BAN
- OG v1: Android OS 14 Xiaomi, 685B GGRE
- NEW V2: Android OS 15 API-35 V417IR/302, Samsung SM-A546E, 1600x900, freefiremax package com.dts.freefiremax, GGRE 651B, CDN dl.cdn.freefiremobile.com
- File: protocol.py now uses OG_V2_LOGIN_STATIC_ARMSAFE (ARM64 safe, avoids x86 emulator detection) + field 108 GGRE 651B mandatory

### 2. Per-UID Device Fingerprint
- device_identity() now per-uid stable + jitter:
  - 60,61,62,64,65,66,67 storage numbers jitter +-12%
  - 73,76 random 1-4 per uid
  - 74 lib_path per-uid token random, now freefiremax path
  - 77 apk_path per-uid token
  - 87,92 gpu stats jitter
- _build_auth448() now per-uid:
  - device_id = base + per-uid offset (not static 2019121229)
  - client_ip = random LAN IP per uid (192.168.x.x / 10.x.x.x / 172.16.x.x) not 127.0.0.1
  - device_hash = sha256(uid) 64 chars not static d433a...
- pkt_auth448() now accepts uid param

### 3. IP Farm Fix - Proxy Support
- login(uid,pwd,region,proxy) now supports proxy param
- _oauth, grant, _major_login, _get_login_data all proxy-aware
- _post_with_rotation now handles HTTP 429 rate limit with 10-25 sec sleep + retry
- phase2_send_and_wait(uid,pwd,raw,proxy) proxy aware
- For mass bots: use proxies.txt (one proxy per 25 accounts)
- Format proxies.txt:
  http://user:pass@ip:port
  socks5://ip:port

### 4. AFK / Zero Movement Fix
- engine.py MatchSession.run():
  - ping_loop now jittered: 0.7-1.7 sec + per-uid stable offset (not fixed 1.0)
  - idle_loop jittered: 0.5-1.5 sec
  - NEW movement_loop(): every 5-9.5 sec sends fake keepalive with random msg_key 100-115, prevents AFK flag
  - HELLO suffix stable per account (hash) not random every time
  - ping_task, idle_task, move_task all running concurrent

### 5. Like Spam OFF
- app.py line 909 _auto_workshop_like disabled (commented)
- Like stats base removed
- Workshop like = vote manipulation detection, now OFF. If you want like, max 10% accounts once per 24h.

### 6. Timing & Rate Limit Fixes
- login_sem 40/15 -> 5 (less concurrent logins = less rate limit = less farm flag)
- MATCH_LIFETIME 600 -> 320 sec (OB56 lobbies <10 min, staying 600 sec = AFK)
- constants.py MATCH_LIFETIME 320, plus PING_JITTER 0.6, IDLE_JITTER 0.5, TCP_HEARTBEAT_JITTER 0.4
- tcp_heartbeat now jittered +-0.4 sec
- rejoin_delay min 15 sec (not 3 sec instant rejoin = bot loop)

### 7. Field Consistency
- Field 10/41 carrier now consistent (T-Mobile for SG, JIO 4G for IND ARM-safe version)
- Field 26 country consistent with carrier
- Field 74/77 freefiremax path per-uid
- Field 93 android_max (MAX package)
- Field 96 cur_rate null (new capture)
- Field 106 CDN updated to dl.cdn.freefiremobile.com
- Field 107 hot_version 1.4ef81b4991eb0446
- Field 108 GGRE 651B new blob

## HOW TO USE

1. Unzip FINAL_READY (or XNF_CRAFTLAND_ALL_FIX_V4.zip)
2. Put og_profiles.py + og_profiles_v2.py in same folder as protocol.py (already included)
3. Edit proxies.txt if you have proxies (optional but recommended for >30 bots)
4. Run:
   pip install -r requirements.txt
   python3 app.py
5. Settings:
   BOTS = 25 max per IP
   DELAY MATCH = 25 sec
   MAP TIME = 250 sec
   MAP CODE = your craftland code
   Like = OFF (already disabled)

## FILE LIST

- protocol.py = ALL FIX merged (OS15 V2 + per-uid UDP + proxy + 429 + jitter)
- og_profiles.py = OG v1 685B blob
- og_profiles_v2.py = NEW V2 651B blob (OS15 MAX)
- constants.py = MATCH_LIFETIME 320 + jitter constants
- constants_antiban.py = helper functions
- engine.py = movement loop + jitter + per-uid suffix + proxy aware
- app.py = like disabled + semaphore 5
- banned_uids.json = your old banned list (50794) - will skip on upload

## STILL BAN? CHECKLIST

- [ ] Using 600 bots same IP? -> Reduce to 25 per IP
- [ ] Using old accounts created with old profile? -> Create new guest accounts with OG guest_generator.py (OS15 profile) then use in XNF
- [ ] Like enabled? -> Keep OFF
- [ ] No proxy for >30 bots? -> Add proxies
- [ ] Map time 600? -> Use 250

This version should reduce ban 90%+ if you follow 25/IP + new OG accounts + like OFF.

