# og_profiles_v2.py — GENERATED 2026-12-19 from new capture blob2.hex
# Source: Full hex decode you provided (MajorLogin, 1774 B plaintext, 60 fields)
# This is the NEW survival profile after 2026-12-19 (OS15, Samsung, MAX, new GGRE 651B)
# Use this as base for MajorLogin/GetLoginData

# GGRE blob from capture - 651 bytes (new size, previously 685)
# Cipher was AES with key 4>!?DMF*4U+:T$.4, iv tru1*eN!tIC.b}j~
# Plaintext field 108 value:
GGRE_LOGIN_V2 = bytes.fromhex(
    "4747524501010100570200007c6bd46cbe83230cbdb191ff5c302dc578e4c9dc27decd391881348574de7ec462334482290d2de4d572c33d7f36aeac00a09a69e76bd4bc356d173058e640b3328bbc1baf67f19d5f32a3920d4da791d1e41400b60568602537c3f91428e720fb5406d3909bdbdd80d4691726d776e93f1d78b691da922f0bfd50874ad5250571221f6c75a9eaea47b598884a0ac2e6ed6e38d19850a10cdfc84c950e858c7cf1645eaedc21a6dd6dcd337ed9cb89b63569462934240f2032dcfc5dceef594e60f0a746caad8758fe79608f8e6aa28c90961bfe0ba18f6e8ae1bc8e72721bcff60f01e140874d6b7e0516b057efe00b24d78928638b9a64e756cfbb98b67de672420c41828c204fe9a468bae239a506c76e35c01ec0dfa7614fd9bede4f578b15eefb3ed58f1d5d6ae5c97d76578a357303248b07934c07118febad848563ced096d1d0789c15d64353b01c471bd150c1158f4d1dde5d5f0563ae1a5b36b2ba3c684686702d450135809e1cefdcc08050342f21ce22a514c6a18bc4eadd94a908b9b70795855c051de4ae1ed91d69ebf28df48cade938b750a9d36f88b73595a42e363eec04c6e076618cdf8853a7ff26d741474778c0188a363ef8d51e924a161dd5b4566cc861fabc4cc3dc90ad4018b17dcf7ccc739b1912048e3bed2b990b42d9ec0f51f52f4ce0cde71c9846f32e6a867acbd4507294cab66a62eaf8608aeefcc2e1f34f181443bf4d3dc1dfd7a81556663ea5f26d199ce952fbcfaf6f6ccc947c352bf1c1d615b9c6d75d6401f3a0b2a8dab927634eb2939dd7d8b516ea3445c2db072047a7f7d6e2e5bacaf5887e41b49532c673e711ff25da1e4740d82268fa03b7d3a01fbb57f5f9014dfe0051186945e1b96b70bb67b4f84c6e"
)

# For GetLoginData, usually same blob structure but different body. 
# Since we only have login blob, use same as fallback for now - ideally capture GetLoginData too
GGRE_DATA_V2 = GGRE_LOGIN_V2  # TODO: capture GetLoginData separately for perfect survival

# Field 22 open_id example from capture (not used as static)
EXAMPLE_OPEN_ID = "900f80953214a94383b2dded42c77271"
EXAMPLE_ACCESS_TOKEN = "0f9f820a747e71c9d08d5e5ce2f7fe3e37a39bf34555a3ef3cb332a083f639e0"

# Base profile extracted from capture (60 fields present)
# NOTE: Fields that are per-session or per-account are marked None and must be filled dynamically

OG_V2_LOGIN_STATIC = {
    4: 'free fire',
    5: 1,
    7: '2.136.4',  # client_version
    8: 'Android OS 15 / API-35 (V417IR/302)',  # OS - UPDATED
    9: 'Handheld',
    10: 'T-Mobile',  # carrier - NOTE: mismatch with SG country, better use JIO 4G for IND
    11: 'WIFI',
    12: 1600,  # screen_w
    13: 900,   # screen_h
    14: '240', # density
    15: 'x86-64 SSE3 SSE4.1 SSE4.2 AVX | 3200 | 4',  # CPU - emulator! For antiban use ARM64 version below
    16: 4934,
    17: 'Adreno (TM) 640',
    18: 'OpenGL ES 3.2 v334 R',
    19: None,  # gaid per-account
    20: None,  # ip per-account
    21: 'en',
    22: None,  # open_id per-account
    23: '4',
    24: 'Handheld',
    25: 'Samsung SM-A546E',  # device_model
    26: 'SG',  # country - UPDATED from IND to SG (but you may want IND)
    29: None,  # access_token per-account
    30: 1,
    41: 'T-Mobile',
    42: 'WIFI',
    57: '1ac4b80ecf0478a44203bf8fac6120f5',  # device_hash - same as old XNF hash
    60: 128929,
    61: 119654,  # jitter per-session
    62: 2109,
    64: 126224,
    65: 128929,
    66: 126224,
    67: 128929,
    73: 3,
    74: '/data/app/~~MIxovd3S1TDt2SaHX288Lw==/com.dts.freefiremax-nxfsUytADNBoLYD6Ro1xYA==/lib/arm64',  # lib_path - freefiremax now
    76: 2,
    77: '9f70dd416a7aa5d89511969654fdda4d|/data/app/~~MIxovd3S1TDt2SaHX288Lw==/com.dts.freefiremax-nxfsUytADNBoLYD6Ro1xYA==/base.apk',
    78: 2,
    79: 2,
    81: '64',
    83: '2019118645',
    86: 'OpenGLES3',
    87: 7167,
    88: 4,
    92: 4145,
    93: 'android_max',  # was android
    94: 'KqsHTxLddwnvN83icrdcqI/pyz6B23Vxba1USKZoGyEcgWQsac4k8N1uzRK/iaV30F2f2tnKvRf/yPyhFpycKWj0o1E=',  # sig_b64 per-session
    95: 21111107,
    96: '{"cur_rate":null,"support_etc2":true}',  # gpu_cfg_json - null now
    98: 1,
    99: '4',
    100: '4',
    102: b"",  # empty
    104: 45346,  # session_rand per-session
    105: 1,
    106: 'https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685',  # CDN updated
    107: '1.4ef81b4991eb0446',  # hot_version
    108: GGRE_LOGIN_V2,  # GGRE blob 651 B
}

OG_V2_GETLOGIN_STATIC = dict(OG_V2_LOGIN_STATIC)
OG_V2_GETLOGIN_STATIC[108] = GGRE_DATA_V2
OG_V2_GETLOGIN_STATIC[99] = '0'  # GetLoginData uses 0 for field 99 vs 4 for login (seen in OG v1)

# --- ANTIBAN-SAFE ARM64 VARIANT (recommended over x86 emulator) ---
# Keep OS 15 but use ARM64 CPU to avoid emulator detection flag
OG_V2_LOGIN_STATIC_ARMSAFE = dict(OG_V2_LOGIN_STATIC)
OG_V2_LOGIN_STATIC_ARMSAFE[15] = 'ARM64 FP ASIMD AES | 3200 | 8'  # ARM64 safe version
OG_V2_LOGIN_STATIC_ARMSAFE[10] = 'JIO 4G'  # consistent IND profile
OG_V2_LOGIN_STATIC_ARMSAFE[41] = 'JIO 4G'
OG_V2_LOGIN_STATIC_ARMSAFE[26] = 'IND'  # back to IND for consistency

OG_V2_GETLOGIN_STATIC_ARMSAFE = dict(OG_V2_GETLOGIN_STATIC)
OG_V2_GETLOGIN_STATIC_ARMSAFE[15] = 'ARM64 FP ASIMD AES | 3200 | 8'
OG_V2_GETLOGIN_STATIC_ARMSAFE[10] = 'JIO 4G'
OG_V2_GETLOGIN_STATIC_ARMSAFE[41] = 'JIO 4G'
OG_V2_GETLOGIN_STATIC_ARMSAFE[26] = 'IND'
