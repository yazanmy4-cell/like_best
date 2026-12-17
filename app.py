import base64
import json
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, request, jsonify
from google.protobuf import descriptor as _descriptor
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import symbol_database as _symbol_database
from google.protobuf.internal import builder as _builder

import like_pb2, like_count_pb2, uid_generator_pb2
from google.protobuf.json_format import MessageToJson

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ACCS_FILE = "accs.txt"
JWT_FILE = "jwt.json"
REFRESH_INTERVAL = 6 * 3600
JWT_MAX_AGE = 6 * 3600

CLIENT_URL_FALLBACK = "https://clientbp.ppmainecoonghj.com"
LOGIN_URL = "https://loginbp.ppmainecoonghj.com"
MAX_WORKERS = 60
LOGIN_WORKERS = 30
TIMEOUT = 10
API_TIMEOUT = 30
API_RETRIES = 3

KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
UNITY_VERSION = "2018.4.12f1"
RELEASE_VER = "OB56"
CLIENT_VER = "1.135.3"

xK = b"4>!?DMF*4U+:T$.4"
xV = b"tru1*eN!tIC.b}j~"
xF = xK
xFI = xV

_sym_db = _symbol_database.Default()
DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(
    b'\n\ndata.proto\"\xbb\x01\n\x04\x44\x61ta\x12\x0f\n\x07\x66ield_2\x18\x02 \x01(\x05\x12\x1e\n\x07\x66ield_5\x18\x05 \x01(\x0b\x32\r.EmptyMessage\x12\x1e\n\x07\x66ield_6\x18\x06 \x01(\x0b\x32\r.EmptyMessage\x12\x0f\n\x07\x66ield_8\x18\x08 \x01(\t\x12\x0f\n\x07\x66ield_9\x18\t \x01(\x05\x12\x1f\n\x08\x66ield_11\x18\x0b \x01(\x0b\x32\r.EmptyMessage\x12\x1f\n\x08\x66ield_12\x18\x0c \x01(\x0b\x32\r.EmptyMessage\"\x0e\n\x0c\x45mptyMessageb\x06proto3'
)
_globals = globals()
_builder.BuildMessageAndEnumDescriptors(DESCRIPTOR, _globals)
_builder.BuildTopDescriptorsAndMessages(DESCRIPTOR, "data_pb2", _globals)
if _descriptor._USE_C_DESCRIPTORS is False:
    DESCRIPTOR._options = None
    _globals["_DATA"]._serialized_start = 15
    _globals["_DATA"]._serialized_end = 202
    _globals["_EMPTYMESSAGE"]._serialized_start = 204
    _globals["_EMPTYMESSAGE"]._serialized_end = 218
Data = _sym_db.GetSymbol("Data")
EmptyMessage = _sym_db.GetSymbol("EmptyMessage")

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"


def log_ok(uid):
    print(f"{GREEN}[OK] UID => {uid} JWT fetched{RESET}")


def log_fail(uid, reason=""):
    print(f"{RED}[FAIL] UID => {uid} {reason}{RESET}")


def log_info(msg):
    print(f"{CYAN}[INFO] {msg}{RESET}")


def log_warn(msg):
    print(f"{YELLOW}[WARN] {msg}{RESET}")


_session = requests.Session()
_session.verify = False


def encrypt_data(plain_text):
    if isinstance(plain_text, str):
        plain_text = bytes.fromhex(plain_text)
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(plain_text, AES.block_size)).hex()


def create_uid_proto(uid):
    pb = uid_generator_pb2.uid_generator()
    pb.saturn_ = int(uid)
    pb.garena = 1
    return pb.SerializeToString()


def create_like_proto(uid):
    pb = like_pb2.like()
    pb.uid = int(uid)
    return pb.SerializeToString()


def EnV_VaRiAnT(n):
    val = max(0, int(n))
    d = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            b |= 0x80
        d.append(b)
        if not val:
            break
    return bytes(d)


def ProToBuF(Fields):
    p = bytearray()
    for f, v in Fields.items():
        if isinstance(v, bool):
            p.extend(EnV_VaRiAnT((f << 3) | 0))
            p.extend(EnV_VaRiAnT(1 if v else 0))
        elif isinstance(v, int):
            p.extend(EnV_VaRiAnT((f << 3) | 0))
            p.extend(EnV_VaRiAnT(v))
        elif isinstance(v, str):
            d = v.encode("utf-8")
            p.extend(EnV_VaRiAnT((f << 3) | 2))
            p.extend(EnV_VaRiAnT(len(d)))
            p.extend(d)
        elif isinstance(v, (bytes, bytearray)):
            d = bytes(v)
            p.extend(EnV_VaRiAnT((f << 3) | 2))
            p.extend(EnV_VaRiAnT(len(d)))
            p.extend(d)
    return bytes(p)


def Read_VaRiAnT(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def Parse_ProToBuF(data):
    fields = {}
    pos = 0
    n = len(data)
    while pos < n:
        try:
            key, pos = Read_VaRiAnT(data, pos)
        except Exception:
            break
        fn = key >> 3
        wt = key & 0x07
        try:
            if wt == 0:
                val, pos = Read_VaRiAnT(data, pos)
            elif wt == 2:
                ln, pos = Read_VaRiAnT(data, pos)
                if ln < 0 or pos + ln > n:
                    break
                val = data[pos:pos + ln]
                pos += ln
            elif wt == 5:
                if pos + 4 > n:
                    break
                val = data[pos:pos + 4]
                pos += 4
            elif wt == 1:
                if pos + 8 > n:
                    break
                val = data[pos:pos + 8]
                pos += 8
            else:
                break
        except Exception:
            break
        fields.setdefault(fn, []).append(val)
    return fields


def Ua():
    versions = [
        "4.0.18P6", "4.0.19P7", "4.0.20P1", "4.1.0P3", "4.1.5P2",
        "4.2.1P8", "4.2.3P1", "5.0.1B2", "5.0.2P4", "5.1.0P1",
        "5.2.0B1", "5.2.5P3", "5.3.0B1", "5.3.2P2", "5.4.0P1",
        "5.4.3B2", "5.5.0P1", "5.5.2P3",
    ]
    return random.choice(versions)


def Strip_MajorLogin_Prefix(body):
    if not body or len(body) <= 64:
        return body
    try:
        if 8 in Parse_ProToBuF(body):
            return body
    except Exception:
        pass
    try:
        if 8 in Parse_ProToBuF(body[64:]):
            return body[64:]
    except Exception:
        pass
    return body[64:]


def PyL(access_token, open_id):
    f = {}
    f[3] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    f[4] = "free fire"
    f[5] = 1
    f[7] = CLIENT_VER
    f[8] = "Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
    f[9] = "Handheld"
    f[10] = "Mobilis"
    f[11] = "WIFI"
    f[12] = 1280
    f[13] = 720
    f[14] = "240"
    f[15] = "x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 4"
    f[16] = 7971
    f[17] = "Adreno (TM) 750"
    f[18] = "OpenGL ES 3.1 v1"
    f[19] = "Google|9cc73f7a-91f6-40f6-87ec-5b67e597eb8c"
    f[20] = f"{random.randint(103, 223)}.{random.randint(10, 250)}.{random.randint(10, 250)}.{random.randint(10, 250)}"
    f[21] = "ar"
    f[22] = open_id
    f[23] = "4"
    f[24] = "Handheld"
    f[25] = "Xiaomi 2210132C"
    f[26] = "ME"
    f[29] = access_token
    f[30] = 1
    f[41] = "Mobilis"
    f[42] = "WIFI"
    f[57] = "7428b253defc164018c604a1ebbfebdf"
    f[60] = 51606
    f[61] = 48000
    f[62] = 2519
    f[63] = 726
    f[64] = 24030
    f[65] = 28234
    f[66] = 50282
    f[67] = 51606
    f[73] = 2
    f[74] = "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64"
    f[76] = 1
    f[77] = "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk"
    f[78] = 3
    f[79] = 2
    f[81] = "64"
    f[83] = "2019121489"
    f[85] = 3
    f[86] = "OpenGLES2"
    f[87] = 4095
    f[88] = 4
    f[89] = b"FwQVTgUPX1UaUllDDwcWCRBpWAUOUgsvA1snWlBaO1kFYg=="
    f[92] = 7210
    f[93] = "android"
    f[94] = "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0="
    f[95] = 21111207
    f[96] = '{"cur_rate":null,"support_etc2":false}'
    f[97] = 1
    f[98] = 1
    f[99] = "4"
    f[100] = "4"
    f[102] = bytes.fromhex("42501612005d5e004a570f445e07160e4a6e0f020f5d0f7d5c0f7c0b535d6d0f0262")
    f[104] = 43321
    f[105] = 1
    f[106] = "https://dl.ak.freefiremobile.com/live/ABHotUpdates/|https://core-ak.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"
    f[107] = "1.108e74e66cea27d2"
    f[108] = bytes.fromhex(
        "47475245010101007a020000cff8833a5bee5906e5491c638e6fa114a744e3e5e131eac82310"
        "a768847fb8358a817489c1945625a1344568c754ead36f88f25313b5749eecaaaa3a81f91d6bf2"
        "efab57aec61f459261933d46ac0835f156906845d2bf0a36bc2dcbfaecd52f398451f027a960103"
        "c56929296c279bb428a2fb877d51a453853da6dae08a5cf7177ff990b78adcf8e13e4ec37ba9d65"
        "73f3fcbb33f24c455cdf062fec3ff9c2f920dbec40bd27f1703dbf258c6a335cfcc6a1da0ea6d8f1"
        "398c3c30cb71664fda515b81ea574bd5e9d17e0f4893a1fcbc9ad0397476ae29c6181d6bdaaef513"
        "9dda6120f23ba15654edbbf9b656ad8892debe8e2ca14be60c59ef8e02af8521c3fc7b6ca72be69a0"
        "124992a6149ce372031053a0de911d0b69fdab5eb3111e7bca4214ec70c770dce025496730de0e06"
        "74e3a9574872596193b399aa4ac78a77ba91499bb9eddd50d5bb76b74ed9bb34ffddfad145caa8c62"
        "7e09b1b9845c71a38bc4b8551d706a8bcb7906a1db46a8e28b93110e64aafe19c65fca22871b347a1"
        "bb1274ef34aa3dca5a13538039969970023565968470f021627f84062e8d6a86a527fd61e8bf0e5fe"
        "6a76a06bf338f4369ab0ebe1f1968d814ced7504ccc7fe6af86bb1eb3a2e243ededc38d72b41b414c3"
        "98500d3132147b991c589cd1096b1d3d777c2cfae8076f044e1812cdfc645af4eeacaa57ebc8636ae5"
        "390c52b7206754ed5674b94cdf124878f56682cfc10b4c9c2695a74afb63a47b106ad76688cf936554"
        "d9dca3bcf20da3c5f52842dc7449c32c4323bb748753eb5839303c482e3b25471ab4f75c507354a478f"
        "1f0c6cab601d4e63653c5bc756dd5cd687d47b0825bda0b728faef36a9db60cd2e8e2dfe001a94fc5f"
        "7773117c13ca7d97ea3578ef3933ce6db8f5394665aebebd4ea34b7e009744519255da18e0e8c11cd3e54"
    )
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(ProToBuF(f), 16))


def GeT_AccEss(uid, password):
    url = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    headers = {"User-Agent": Ua(), "Content-Type": "application/json; charset=utf-8"}
    for attempt in range(1, API_RETRIES + 1):
        try:
            r = _session.post(
                url,
                headers=headers,
                json={
                    "client_id": 100067,
                    "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
                    "client_type": 2,
                    "device_id": "",
                    "password": str(password).strip(),
                    "response_type": "token",
                    "uid": int(str(uid).strip()),
                },
                timeout=API_TIMEOUT,
            )
            if r.status_code not in (200, 201):
                if attempt < API_RETRIES:
                    time.sleep(2 * attempt)
                    continue
                return None
            j = r.json()
            if j.get("code") != 0:
                return None
            data = j.get("data") or {}
            if not data.get("access_token") or not data.get("open_id"):
                return None
            return {"access_token": data["access_token"], "open_id": data["open_id"]}
        except Exception:
            if attempt < API_RETRIES:
                time.sleep(2 * attempt)
                continue
            return None
    return None


def MajorLogin(payload):
    url = f"{LOGIN_URL}/MajorLogin"
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept-Encoding": "identity",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VER,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
        "Host": "loginbp.ppmainecoonghj.com",
    }
    try:
        r = _session.post(url, headers=headers, data=payload, timeout=API_TIMEOUT)
        if r.status_code not in (200, 201):
            return None
        return r.content if r.content else None
    except Exception:
        return None


def perform_login_jwt(access_token, open_id):
    login_payload = PyL(access_token, open_id)
    ml = MajorLogin(login_payload)
    if not ml:
        return None, CLIENT_URL_FALLBACK
    body = Strip_MajorLogin_Prefix(ml)
    parsed = Parse_ProToBuF(body)
    jwt_raw = parsed.get(8)
    if not jwt_raw:
        return None, CLIENT_URL_FALLBACK
    jwt_val = jwt_raw[0]
    jwt_token = jwt_val.decode(errors="ignore").strip() if isinstance(jwt_val, bytes) else str(jwt_val).strip()
    if not jwt_token:
        return None, CLIENT_URL_FALLBACK
    url_raw = parsed.get(10)
    client_url = CLIENT_URL_FALLBACK
    if url_raw:
        u_val = url_raw[0]
        u_str = (u_val.decode(errors="ignore") if isinstance(u_val, bytes) else str(u_val)).strip()
        if u_str:
            client_url = u_str if u_str.startswith(("http://", "https://")) else f"https://{u_str}"
    return jwt_token, client_url.rstrip("/")


def login(uid, password):
    td = GeT_AccEss(uid, password)
    if not td:
        log_fail(uid, "Garena access_token failed")
        return None
    jwt_token, client_url = perform_login_jwt(td["access_token"], td["open_id"])
    if not jwt_token:
        log_fail(uid, "MajorLogin JWT failed")
        return None
    log_ok(uid)
    return {
        "jwt": jwt_token,
        "access_token": td["access_token"],
        "open_id": td["open_id"],
        "account_id": uid,
        "chat_host": "",
        "chat_port": "",
        "uid": uid,
        "password": password,
        "client_url": client_url,
    }


def get_player_info(uid, jwt, client_url=CLIENT_URL_FALLBACK):
    enc_uid = encrypt_data(create_uid_proto(uid))
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {jwt}",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VER,
    }
    try:
        res = _session.post(
            f"{client_url.rstrip('/')}/GetPlayerPersonalShow",
            data=bytes.fromhex(enc_uid),
            headers=headers,
            timeout=TIMEOUT,
        )
        if res.status_code == 200:
            pb = like_count_pb2.Info()
            pb.ParseFromString(res.content)
            data = json.loads(MessageToJson(pb))
            acc = data.get("AccountInfo", {})
            likes = int(acc.get("Likes", 0))
            nick = acc.get("PlayerNickname", "Unknown")
            level = int(acc.get("Level", 0))
            return nick, likes, level
    except Exception:
        pass
    return None, 0, 0


def _send_one_like(jwt, enc_like, headers, client_url):
    try:
        r = _session.post(
            f"{client_url.rstrip('/')}/LikeProfile",
            headers={**headers, "Authorization": f"Bearer {jwt}"},
            data=bytes.fromhex(enc_like),
            timeout=TIMEOUT,
        )
        return r.status_code == 200
    except Exception:
        return False


def send_likes_once(uid, jwts, client_url=CLIENT_URL_FALLBACK):
    if not jwts:
        return None, 0, 0, 0, 0
    nick, before, level = get_player_info(uid, jwts[0], client_url)
    enc_like = encrypt_data(create_like_proto(uid))
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VER,
    }
    sent = 0
    workers = min(len(jwts), MAX_WORKERS)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_send_one_like, jwt, enc_like, headers, client_url) for jwt in jwts]
        for f in as_completed(futures):
            try:
                if f.result():
                    sent += 1
            except Exception:
                pass
    failed = len(jwts) - sent
    log_info(f"{uid}: ok {sent}/{len(jwts)} fail {failed}")
    time.sleep(2)
    _, after, _ = get_player_info(uid, jwts[0], client_url)
    return nick, before, after, sent, level


def load_accounts():
    accounts = []
    if not os.path.exists(ACCS_FILE):
        log_warn(f"{ACCS_FILE} not found")
        return accounts
    with open(ACCS_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split("|")
            if len(parts) >= 2:
                uid = parts[0].strip()
                pw = parts[1].strip()
                if uid and pw:
                    accounts.append((uid, pw))
    return accounts


def save_jwts(working):
    data = []
    for w in working:
        data.append({
            "uid": w["uid"],
            "pw": w["pw"],
            "jwt": w["jwt"],
            "account_id": w.get("account_id", w["uid"]),
            "chat_host": w.get("chat_host", ""),
            "chat_port": w.get("chat_port", ""),
            "client_url": w.get("client_url", CLIENT_URL_FALLBACK),
            "saved_at": int(time.time()),
        })
    with open(JWT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    log_info(f"Saved {len(data)} JWTs to {JWT_FILE}")


def load_jwts():
    if not os.path.exists(JWT_FILE):
        return []
    try:
        with open(JWT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            return []
        now = int(time.time())
        for d in data:
            d["age_hours"] = (now - d.get("saved_at", 0)) / 3600
        return data
    except Exception as e:
        log_warn(f"Failed to load {JWT_FILE}: {e}")
        return []


def load_fresh_working():
    saved = load_jwts()
    if not saved:
        return []
    fresh = [s for s in saved if s.get("jwt") and s.get("age_hours", 999) < (JWT_MAX_AGE / 3600)]
    if not fresh:
        return []
    working = []
    for s in fresh:
        working.append({
            "uid": s["uid"],
            "pw": s.get("pw", ""),
            "jwt": s["jwt"],
            "account_id": s.get("account_id", s["uid"]),
            "chat_host": s.get("chat_host", ""),
            "chat_port": s.get("chat_port", ""),
            "client_url": s.get("client_url", CLIENT_URL_FALLBACK),
        })
    log_info(f"Loaded {len(working)} fresh JWTs from {JWT_FILE} (no login needed)")
    return working


def _try_login_one(args):
    i, total, uid, pwd = args
    try:
        bot = login(uid, pwd)
        if bot and bot.get("jwt"):
            return (i, total, uid, pwd, bot, None)
        return (i, total, uid, pwd, None, "fail")
    except Exception as e:
        return (i, total, uid, pwd, None, str(e)[:60])


def check_all_accounts(accounts=None):
    if accounts is None:
        accounts = load_accounts()
    if not accounts:
        log_warn("No accounts to login")
        return []
    log_info(f"Total accounts: {len(accounts)}")
    log_info(f"Fetching JWTs with {LOGIN_WORKERS} threads...")
    working = []
    failed = []
    total = len(accounts)
    tasks = [(i, total, uid, pwd) for i, (uid, pwd) in enumerate(accounts, 1)]
    with ThreadPoolExecutor(max_workers=LOGIN_WORKERS) as ex:
        futures = [ex.submit(_try_login_one, t) for t in tasks]
        for f in as_completed(futures):
            i, total, uid, pwd, bot, err = f.result()
            if bot:
                working.append({
                    "uid": uid,
                    "pw": pwd,
                    "jwt": bot["jwt"],
                    "account_id": bot.get("account_id", uid),
                    "chat_host": bot.get("chat_host", ""),
                    "chat_port": bot.get("chat_port", ""),
                    "client_url": bot.get("client_url", CLIENT_URL_FALLBACK),
                })
            else:
                failed.append(uid)
    log_info(f"Working: {len(working)} | Failed: {len(failed)}")
    if working:
        save_jwts(working)
    return working


def refresh_jwts(working):
    accounts = [(w["uid"], w["pw"]) for w in working if w.get("pw")]
    if not accounts:
        return []
    return check_all_accounts(accounts)


def jwt_refresh_loop(working_holder, stop_event):
    while not stop_event.is_set():
        for _ in range(REFRESH_INTERVAL // 30):
            if stop_event.is_set():
                return
            time.sleep(30)
        if stop_event.is_set():
            return
        log_info(f"[{time.strftime('%H:%M:%S')}] Refreshing JWTs (6h interval)...")
        try:
            new_working = refresh_jwts(working_holder["data"])
            if new_working:
                working_holder["data"] = new_working
                log_info(f"JWT refresh OK: {len(new_working)} tokens")
            else:
                log_warn("JWT refresh failed, keeping old tokens")
        except Exception as e:
            log_warn(f"JWT refresh error: {e}")


def autolike_loop(working_holder, stop_event, target_uid):
    while not stop_event.is_set():
        now = time.localtime()
        if now.tm_hour == 4 and now.tm_min == 0:
            log_info(f"[{time.strftime('%H:%M:%S')}] Autolike starting for {target_uid}...")
            try:
                wl = working_holder["data"]
                jwts = [w["jwt"] for w in wl if w.get("jwt")]
                cu = wl[0].get("client_url", CLIENT_URL_FALLBACK) if wl else CLIENT_URL_FALLBACK
                if jwts:
                    nick, before, after, sent, level = send_likes_once(target_uid, jwts, cu)
                    if nick:
                        log_info(f"Autolike done: {nick} | {before} -> {after} (+{after - before})")
            except Exception as e:
                log_warn(f"Autolike error: {e}")
            time.sleep(3600)
        else:
            time.sleep(30)


app = Flask(__name__)
working_holder = {"data": []}
stop_event = threading.Event()
_bootstrapped = {"done": False}


def bootstrap():
    if _bootstrapped["done"]:
        return
    _bootstrapped["done"] = True
    working = load_fresh_working()
    if not working:
        accounts = load_accounts()
        working = check_all_accounts(accounts)
    if working:
        working_holder["data"] = working
        threading.Thread(target=jwt_refresh_loop, args=(working_holder, stop_event), daemon=True).start()
        log_info("Auto-refresh thread started (every 6h)")
    else:
        log_warn("No working accounts at bootstrap")


@app.before_request
def _ensure_boot():
    bootstrap()


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "DoNe By YAzan",
        "version": RELEASE_VER,
        "client_version": CLIENT_VER,
        "endpoints": {
            "like": "/like?uid=UID",
            "autolike": "/autolike?uid=UID",
            "tokens": "/tokens",
        },
    })


@app.route("/like", methods=["GET"])
def like_endpoint():
    uid = request.args.get("uid")
    if not uid or not uid.isdigit():
        return jsonify({"error": "invalid uid"}), 400
    wl = working_holder["data"]
    jwts = [w["jwt"] for w in wl if w.get("jwt")]
    if not jwts:
        return jsonify({"error": "no tokens available"}), 503
    cu = wl[0].get("client_url", CLIENT_URL_FALLBACK)
    nick, before, after, sent, level = send_likes_once(uid, jwts, cu)
    if nick is None:
        return jsonify({"error": "failed to fetch target"}), 500
    return jsonify({
        "uid": uid,
        "name": nick,
        "level": level,
        "before": before,
        "after": after,
        "gained": after - before,
        "sent": sent,
        "total_tokens": len(jwts),
    })


@app.route("/autolike", methods=["GET"])
def autolike_endpoint():
    uid = request.args.get("uid")
    if not uid or not uid.isdigit():
        return jsonify({"error": "invalid uid"}), 400
    wl = working_holder["data"]
    jwts = [w["jwt"] for w in wl if w.get("jwt")]
    if not jwts:
        return jsonify({"error": "no tokens available"}), 503
    threading.Thread(target=autolike_loop, args=(working_holder, stop_event, uid), daemon=True).start()
    return jsonify({"status": "autolike started", "uid": uid, "schedule": "daily 04:00"})


@app.route("/tokens", methods=["GET"])
def tokens_endpoint():
    wl = working_holder["data"]
    return jsonify({
        "count": len(wl),
        "uids": [w["uid"] for w in wl],
        "fresh": all(
            (time.time() - w.get("saved_at", 0)) < JWT_MAX_AGE for w in wl
        ) if wl else False,
    })


@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not Found"}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({"error": "Internal Server Error"}), 500


if __name__ == "__main__":
    bootstrap()
    app.run(host="0.0.0.0", port=8080, debug=False, use_reloader=False)