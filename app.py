#!/usr/bin/env python3
import sys, json, urllib.request, urllib.error, base64, hashlib, hmac, os, gzip, ssl
import io, asyncio, httpx
from flask import Flask, request, jsonify, Response, send_file
from Crypto.Cipher import AES as AES_Cipher
from google.protobuf import json_format
from PIL import Image, ImageDraw, ImageFont
import concurrent.futures

from proto import AccountPersonalShow_pb2

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

AES_KEY = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
AES_IV  = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
MSDK_IP = os.environ.get('MSDK_IP', '') or '3.6.245.111'
ACCOUNT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'account.json')

# CDN URL for icons
ICON_CDN_BASE64 = "aHR0cHM6Ly9jZG4uanNkZWxpdnIubmV0L2doL1NoYWhHQ3JlYXRvci9pY29uQG1haW4vUE5H"
ICON_CDN_URL = base64.b64decode(ICON_CDN_BASE64).decode("utf-8")

# Font files
current_dir = os.path.dirname(os.path.abspath(__file__))
FONT_FILE = os.path.join(current_dir, "arial_unicode_bold.otf")
FONT_CHEROKEE = os.path.join(current_dir, "NotoSansCherokee.ttf")

# Banner generation constants
AVATAR_ZOOM = 1.26
AVATAR_SHIFT_Y = 0
AVATAR_SHIFT_X = 0
BANNER_START_X = 0.25
BANNER_START_Y = 0.29
BANNER_END_X = 0.81
BANNER_END_Y = 0.65

_session = {'acc': None, 'jwt': None}

def _varint(val):
    out = b''
    while val > 0x7F:
        out += bytes([(val & 0x7F) | 0x80]); val >>= 7
    return out + bytes([val & 0x7F])

def _pack(fn, wt, val):
    tag = _varint(fn << 3 | wt)
    if wt == 0:  return tag + val
    if wt == 2:  return tag + _varint(len(val)) + val
    return tag

def encrypt(data):
    pad = 16 - (len(data) % 16)
    cipher = AES_Cipher.new(AES_KEY, AES_Cipher.MODE_CBC, AES_IV)
    return cipher.encrypt(data + bytes([pad] * pad))

class PR:
    def __init__(self, d): self.d = d; self.p = 0
    def rv(self):
        v = 0; s = 0
        while self.p < len(self.d):
            b = self.d[self.p]; self.p += 1
            v |= (b & 0x7F) << s; s += 7
            if b < 0x80: break
        return v
    def rm(self):
        f = {}
        while self.p < len(self.d):
            try:
                t = self.rv(); fn = t >> 3; wt = t & 7
                if wt == 0:   v = self.rv()
                elif wt == 2: l = self.rv(); v = self.d[self.p:self.p+l]; self.p += l
                else:         break
            except: break
            if fn: f[fn] = v
        return f

def _rebuild(msg):
    out = b''
    for fn in sorted(msg.keys()):
        v = msg[fn]
        if isinstance(v, bytes): out += _pack(fn, 2, v)
        elif isinstance(v, int):  out += _pack(fn, 0, _varint(v))
        elif isinstance(v, str):  out += _pack(fn, 2, v.encode())
    return out

def msdk(url, body):
    data = json.dumps(body, separators=(',', ':')).encode()
    sig = hmac.new(CLIENT_SECRET.encode(), data, hashlib.sha256).hexdigest()
    try:
        req = urllib.request.Request(url, data=data, method='POST', headers={
            'User-Agent': 'GarenaMSDK/4.0.42', 'Accept-Encoding': 'gzip',
            'Content-Type': 'application/json; charset=utf-8',
            'Authorization': f'Signature {sig}'})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = r.read()
        if d[:2] == b'\x1f\x8b': d = gzip.decompress(d)
        return json.loads(d)
    except urllib.error.URLError as e:
        if 'Name or service not known' in str(e) or 'Temporary failure' in str(e):
            from urllib.parse import urlparse
            parsed = urlparse(url)
            ip_url = url.replace(parsed.netloc, MSDK_IP)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(ip_url, data=data, method='POST', headers={
                'User-Agent': 'GarenaMSDK/4.0.42', 'Accept-Encoding': 'gzip',
                'Content-Type': 'application/json; charset=utf-8',
                'Authorization': f'Signature {sig}', 'Host': parsed.netloc})
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                d = r.read()
            if d[:2] == b'\x1f\x8b': d = gzip.decompress(d)
            return json.loads(d)
        raise

MAJOR_LOGIN_B64 = (
    "GhMyMDI2LTA3LTEwIDEyOjM2OjM3IglmcmVlIGZpcmUoAToIMS4xMjYuMTFCNUFuZHJvaWQg"
    "T1MgOC4xLjAgLyBBUEktMjcgKE8xMTAxOS9WMTEuMC4xMC4wLk9GSU1JWE0pSghIYW5kaGVs"
    "ZFIEUm9iaVoEV0lGSWCvDGjuBXIDNDQweh1BUk02NCBGUCBBU0lNRCBBRVMgfCAyMzAxIHwg"
    "OIAB/ByKARRQb3dlclZSIFJvZ3VlIEdFODMyMJIBH09wZW5HTCBFUyAzLjIgYnVpbGQgMS45"
    "QDQ5NzE4OTSaAStHb29nbGV8NWU4YWU0YmMtZDA1Zi00YzE4LWJkMjctY2FjNmJhMmUxMDYy"
    "ogEOMTAzLjE0NC4xOTguOTSqAQJlbrIBIDQ2ZTgxMzVhOTUxNzQzODg4NDY1YmI2ZDczMjAx"
    "OTc0ugEBNMIBCEhhbmRoZWxkygEOWGlhb21pIE1JIFBMQVnSAQJCROoBQGQ0YmJhMGJmZmMw"
    "MDM0MzhhNmRiYmQ1OWU1MGM2MzA1NTk1ZThmNjMxMjc2ODA5ZGJjZDEyMDNiMTI1YjY1NmXw"
    "AQHKAgRSb2Jp0gIEV0lGScoDIDc0MjhiMjUzZGVmYzE2NDAxOGM2MDRhMWViYmZlYmRm4APV"
    "nAPoA9uNAvAD3xb4AzCABOuOAogE1ZwDkATrjgKYBNWcA8gEAdIEPy9kYXRhL2FwcC9jb20u"
    "ZHRzLmZyZWVmaXJldGgtRWQzdDlLY2JyMGgteFZseTNGdDQzUT09L2xpYi9hcm02NOAEAeoE"
    "XzRjMzIyYWViNTY0NDRmZWFhMTUxZDFlYTkxYThmN2YyfC9kYXRhL2FwcC9jb20uZHRzLmZy"
    "ZWVmaXJldGgtRWQzdDlLY2JyMGgteFZseTNGdDQzUT09L2Jhc2UuYXBr8AQD+AQCigUCNjSa"
    "BQoyMDE5MTIwNzc2qAUCsgUJT3BlbkdMRVMyuAX/A8AFBOAFh3/qBQdhbmRyb2lk8gVcS3Fz"
    "SFR4aU5uTEhkN2Y2VEZJcCtZNE1lbjhVa2xOeHdjUmlEeWVmR3liY0Vncit6K2NXU1U2NGtm"
    "Z2NDaUJwQnl0S015WFBjMmtoaHBTeFY5alpNRDAxV1RSaz34BYPkBoIGJnsiY3VyX3JhdGUi"
    "Om51bGwsInN1cHBvcnRfZXRjMiI6ZmFsc2V9iAYBkAYBmgYBNKIGATSyBglDAExFUAoMUTQ="
)

def grant_token(uid, password):
    r = msdk('https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant',
             {'client_id': 100067, 'client_secret': CLIENT_SECRET, 'client_type': 2,
              'password': password, 'response_type': 'token', 'uid': uid})
    return r.get('data', {})

def get_jwt(acc):
    raw = base64.b64decode(MAJOR_LOGIN_B64)
    m = PR(raw).rm()
    m[1] = acc['uid']; m[22] = acc['open_id']
    m[29] = acc['access_token']; m[33] = acc['uid']; m[34] = acc['nickname']
    enc = encrypt(_rebuild(m))
    req = urllib.request.Request('https://loginbp.ggpolarbear.com/MajorLogin', data=enc,
        method='POST', headers={
            'User-Agent': 'UnityPlayer/2022.3.47f1', 'Accept-Encoding': 'gzip',
            'X-GA': 'v1 1', 'ReleaseVersion': 'OB54', 'X-Unity-Version': '2022.3.47f1',
            'Content-Type': 'application/x-www-form-urlencoded'})
    with urllib.request.urlopen(req, timeout=15) as r:
        d = r.read()
    if d[:2] == b'\x1f\x8b': d = gzip.decompress(d)
    if len(d) % 16 == 0:
        try:
            c = AES_Cipher.new(AES_KEY, AES_Cipher.MODE_CBC, AES_IV)
            pt = c.decrypt(d); pad = pt[-1]; d = pt[:-pad]
        except: pass
    j = PR(d).rm().get(8, b'')
    if isinstance(j, bytes) and len(j) > 60: return j.decode()
    raise Exception("No JWT")

def load_account():
    try:
        with open(ACCOUNT_FILE) as f:
            return json.load(f)
    except:
        return None

def init_session():
    cfg = load_account()
    if not cfg or not cfg.get('uid') or not cfg.get('password'):
        raise Exception("account.json must have uid and password")
    uid = cfg['uid']; pw = cfg['password']
    at = cfg.get('access_token', '')
    oi = cfg.get('open_id', '')
    nick = cfg.get('nickname', '')
    if not at or not oi:
        try:
            td = grant_token(uid, pw)
            at = td.get('access_token', '')
            oi = td.get('open_id', '')
            nick = td.get('nickname', '')
        except: pass
    if not at or not oi:
        raise Exception(f"Grant failed for uid {uid}")
    acc = {'uid': uid, 'access_token': at, 'open_id': oi,
           'nickname': nick, 'password': pw}
    jwt = get_jwt(acc)
    _session['acc'] = acc
    _session['jwt'] = jwt

def _headers(jwt):
    return {'User-Agent': 'UnityPlayer/2022.3.47f1', 'Accept-Encoding': 'gzip',
            'Authorization': f'Bearer {jwt}', 'X-GA': 'v1 1',
            'ReleaseVersion': 'OB54', 'Content-Type': 'application/octet-stream',
            'X-Unity-Version': '2022.3.47f1'}

def _init_check():
    if not _session.get('jwt'):
        init_session()

def _req_raw(endpoint, body):
    _init_check()
    req = urllib.request.Request(f'https://clientbp.ggpolarbear.com/{endpoint}',
        data=encrypt(body), method='POST', headers=_headers(_session['jwt']))
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read()
    if raw[:2] == b'\x1f\x8b': raw = gzip.decompress(raw)
    if len(raw) > 16 and len(raw) % 16 == 0:
        try:
            c = AES_Cipher.new(AES_KEY, AES_Cipher.MODE_CBC, AES_IV)
            pt = c.decrypt(raw); pad = pt[-1]; raw = pt[:-pad]
        except: pass
    return raw

def _each_field(data):
    p = PR(data); out = []
    while p.p < len(data):
        t = p.rv(); fn = t >> 3; wt = t & 7
        if wt == 0: v = p.rv()
        elif wt == 2: l = p.rv(); v = data[p.p:p.p+l]; p.p += l
        else: break
        out.append((fn, wt, v))
    return out

def _msg(data):
    return {fn: v for fn, _, v in _each_field(data) if v is not None}

def player_show(target_uid):
    body = _pack(1, 0, _varint(target_uid))
    body += _pack(2, 0, _varint(7)) + _pack(4, 0, _varint(1)) + _pack(5, 0, _varint(1))
    return _req_raw('GetPlayerPersonalShow', body)

def account_info(target_uid):
    body = _pack(1, 0, _varint(target_uid)) + _pack(2, 0, _varint(4))
    return _req_raw('GetAccountInfoByAccountID', body)

def _ts(v):
    import datetime
    return datetime.datetime.fromtimestamp(v).strftime('%Y-%m-%d %H:%M') if isinstance(v, int) and v > 1700000000 else None

def _s(v):
    return v.decode('utf-8', errors='ignore') if isinstance(v, bytes) else ''

def _img(item_id):
    if not item_id: return None
    try:
        iid = int(str(item_id).lstrip('0'))
        if iid < 100: return None
        return f'{ICON_CDN_URL}/{iid}.png'
    except: return None

def parse_show(raw):
    msg = AccountPersonalShow_pb2.AccountPersonalShowInfo()
    msg.ParseFromString(raw)
    data = json.loads(json_format.MessageToJson(msg))
    basic = data.get('basicInfo', {})
    clan = data.get('clanBasicInfo', {})
    profile = data.get('profileInfo', {})
    return {
        'nickname': basic.get('nickname', ''),
        'exp': basic.get('exp', 0),
        'region': basic.get('region', ''),
        'level': basic.get('level', 0),
        'likes': basic.get('liked', 0),
        'badge_id': basic.get('badgeId', 0),
        'badge_cnt': basic.get('badgeCnt', 0),
        'banner_id': basic.get('bannerId', 0),
        'avatar': basic.get('headPic', 0),
        'br_rank': basic.get('maxRank', 0),
        'br_points': basic.get('rankingPoints', 0),
        'show_br_rank': basic.get('showBrRank', 0),
        'show_cs_rank': basic.get('showCsRank', 0),
        'cs_rank': basic.get('csMaxRank', 0),
        'cs_points': basic.get('csRankingPoints', 0),
        'season_id': basic.get('seasonId', 0),
        'title': basic.get('title', 0),
        'account_type': basic.get('accountType', 0),
        'has_elite_pass': basic.get('hasElitePass', 0),
        'is_deleted': basic.get('isDeleted', 0),
        'periodic_rank': basic.get('periodicRank', 0),
        'periodic_rank_points': basic.get('periodicRankingPoints', 0),
        'peak_rank_pos': basic.get('peakRankPos', 0),
        'cs_peak_rank_pos': basic.get('csPeakRankPos', 0),
        'last_seen': basic.get('lastLoginAt', 0),
        'created': basic.get('createAt', 0),
        'version': basic.get('releaseVersion', ''),
        'clan_id': clan.get('clanId', 0),
        'match_likes': data.get('matchLikes', basic.get('liked', 0)),
        'weapon_ids': basic.get('weaponSkinShows', []),
        'clan': {
            'name': clan.get('clanName', ''),
            'id': clan.get('clanId', 0),
            'level': clan.get('clanLevel', 0),
            'members': clan.get('memberNum', 0),
            'capacity': clan.get('capacity', 0),
            'owner_id': clan.get('captainId', 0),
            'honor_points': clan.get('honorPoint', 0),
        } if clan else None,
        'outfit': profile.get('clothes', []) if profile else [],
        'skills': profile.get('equipedSkills', []) if profile else [],
        'credit_score': data.get('creditScoreInfo'),
        'pet': data.get('petInfo'),
        'social': data.get('socialInfo'),
        'diamond_cost': data.get('diamondCostRes'),
        'captain': data.get('captainBasicInfo'),
        'basic_raw': {k: v for k, v in basic.items() if k not in (
            'nickname','exp','region','level','liked','badgeId','badgeCnt',
            'bannerId','headPic','maxRank','rankingPoints','showBrRank',
            'showCsRank','csMaxRank','csRankingPoints','seasonId','title',
            'accountType','hasElitePass','isDeleted','periodicRank',
            'periodicRankingPoints','peakRankPos','csPeakRankPos',
            'lastLoginAt','createAt','releaseVersion','weaponSkinShows')},
        'profile_raw': {k: v for k, v in profile.items() if k not in ('clothes','equipedSkills')},
    }

def parse_account(raw):
    f = _msg(raw)
    return {
        'nickname': _s(f.get(3)), 'exp': f.get(4, 0),
        'region': _s(f.get(5)), 'level': f.get(6, 0),
        'likes': f.get(7, 0), 'badge_id': f.get(9, 0),
        'badge_cnt': f.get(10, 0), 'banner_id': f.get(11, 0),
        'avatar': f.get(12, 0), 'br_rank': f.get(14, 0),
        'br_points': f.get(15, 0), 'show_br_rank': f.get(16, 0),
        'show_cs_rank': f.get(17, 0), 'cs_rank': f.get(18, 0),
        'cs_points': f.get(19, 0), 'season_id': f.get(20, 0),
        'title': f.get(21, 0), 'account_type': f.get(22, 0),
        'has_elite_pass': f.get(23, 0), 'last_seen': _ts(f.get(24)),
        'is_deleted': f.get(25, 0), 'periodic_rank': f.get(26, 0),
        'periodic_rank_points': f.get(27, 0),
        'peak_rank_pos': f.get(28, 0), 'cs_peak_rank_pos': f.get(29, 0),
        'clan_id': f.get(38, 0), 'created': _ts(f.get(44)),
        'version': _s(f.get(50)),
    }

# ==================== BANNER GENERATION FUNCTIONS ====================

def load_unicode_font(size, font_path=FONT_FILE):
    try:
        if os.path.exists(font_path):
            return ImageFont.truetype(font_path, size)
    except Exception:
        pass
    return ImageFont.load_default()

async def fetch_icon_bytes(item_id):
    if not item_id or str(item_id) in ("0", "None"):
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(f"{ICON_CDN_URL}/{item_id}.png")
            if resp.status_code == 200:
                return resp.content
    except Exception:
        pass
    return None

def bytes_to_image(img_bytes):
    if img_bytes:
        try:
            return Image.open(io.BytesIO(img_bytes)).convert("RGBA")
        except Exception:
            pass
    return Image.new("RGBA", (100, 100), (0, 0, 0, 0))

def is_cherokee(ch):
    return 0x13A0 <= ord(ch) <= 0x13FF or 0xAB70 <= ord(ch) <= 0xABBF

def build_banner_image(name, level, guild, avatar_bytes, banner_bytes, pin_bytes):
    avatar_img = bytes_to_image(avatar_bytes)
    banner_img = bytes_to_image(banner_bytes)
    pin_img = bytes_to_image(pin_bytes)

    TARGET_HEIGHT = 400

    zoom_size = int(TARGET_HEIGHT * AVATAR_ZOOM)
    avatar_img = avatar_img.resize((zoom_size, zoom_size), Image.LANCZOS)
    c = zoom_size // 2
    h = TARGET_HEIGHT // 2
    avatar_img = avatar_img.crop((
        c - h - AVATAR_SHIFT_X, c - h - AVATAR_SHIFT_Y,
        c + h - AVATAR_SHIFT_X, c + h - AVATAR_SHIFT_Y
    ))

    banner_img = banner_img.rotate(3, expand=True)
    bw, bh = banner_img.size
    banner_img = banner_img.crop((bw * BANNER_START_X, bh * BANNER_START_Y, bw * BANNER_END_X, bh * BANNER_END_Y))
    bw, bh = banner_img.size
    banner_img = banner_img.resize((int(TARGET_HEIGHT * (bw / bh) * 2), TARGET_HEIGHT), Image.LANCZOS)

    final = Image.new("RGBA", (avatar_img.width + banner_img.width, TARGET_HEIGHT))
    final.paste(avatar_img, (0, 0))
    final.paste(banner_img, (avatar_img.width, 0))

    draw = ImageDraw.Draw(final)
    font_big = load_unicode_font(125)
    font_big_c = load_unicode_font(125, FONT_CHEROKEE)
    font_small = load_unicode_font(95)
    font_small_c = load_unicode_font(95, FONT_CHEROKEE)
    font_lvl = load_unicode_font(50)

    def draw_text(x, y, text, f_main, f_alt, stroke):
        text = text or ""
        cx = x
        for ch in text:
            f = f_alt if is_cherokee(ch) else f_main
            for dx in range(-stroke, stroke + 1):
                for dy in range(-stroke, stroke + 1):
                    draw.text((cx + dx, y + dy), ch, font=f, fill="black")
            draw.text((cx, y), ch, font=f, fill="white")
            cx += f.getlength(ch)

    draw_text(avatar_img.width + 65, 40, name or "Unknown", font_big, font_big_c, 4)
    draw_text(avatar_img.width + 65, 220, guild or "", font_small, font_small_c, 3)

    if pin_img.size != (100, 100):
        pin_img = pin_img.resize((130, 130))
        final.paste(pin_img, (0, TARGET_HEIGHT - 130), pin_img)

    lvl = f"Lvl.{level or 0}"
    w, h_txt = draw.textbbox((0, 0), lvl, font=font_lvl)[2:]
    draw.rectangle([final.width - w - 60, TARGET_HEIGHT - h_txt - 50, final.width, TARGET_HEIGHT], fill="black")
    draw.text((final.width - w - 30, TARGET_HEIGHT - h_txt - 40), lvl, font=font_lvl, fill="white")

    out = io.BytesIO()
    final.save(out, "PNG")
    out.seek(0)
    return out

async def generate_banner_png(raw_data):
    """Generate banner image from player data"""
    basic = raw_data.get("basicInfo", {})
    clan = raw_data.get("clanBasicInfo", {})

    name = basic.get("nickname")
    level = basic.get("level")
    guild = clan.get("clanName")
    avatar_id = basic.get("headPic")
    banner_id = basic.get("bannerId")
    pin_id = basic.get("pinId")

    avatar_bytes, banner_bytes, pin_bytes = await asyncio.gather(
        fetch_icon_bytes(avatar_id),
        fetch_icon_bytes(banner_id),
        fetch_icon_bytes(pin_id),
    )

    loop = asyncio.get_event_loop()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        img_io = await loop.run_in_executor(
            pool, build_banner_image, name, level, guild, avatar_bytes, banner_bytes, pin_bytes
        )
    return img_io

def sync_generate_banner(raw_data):
    """Synchronous wrapper for banner generation"""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(generate_banner_png(raw_data))
    finally:
        loop.close()

# ==================== FLASK ROUTES ====================

@app.route('/')
def index():
    return 'FF UID TO INFO API. Usage: /api?uid=UID'

@app.route('/api', methods=['GET'])
def api():
    uid_str = request.args.get('uid', '').strip()
    if not uid_str or not uid_str.isdigit():
        return jsonify({'error': 'Invalid uid'}), 400
    target = int(uid_str)
    try:
        show_fields = player_show(target)
        account_fields = account_info(target)
        show = parse_show(show_fields); acct = parse_account(account_fields)
        
        # Get raw data for banner
        raw_data = {
            'basicInfo': show.get('basic_raw', {}),
            'clanBasicInfo': show.get('clan', {})
        }
        raw_data['basicInfo']['nickname'] = show.get('nickname') or acct.get('nickname')
        raw_data['basicInfo']['level'] = show.get('level') or acct.get('level')
        raw_data['basicInfo']['headPic'] = show.get('avatar') or acct.get('avatar')
        raw_data['basicInfo']['bannerId'] = show.get('banner_id') or acct.get('banner_id')
        raw_data['clanBasicInfo']['clanName'] = show.get('clan', {}).get('name')
        
        # Generate banner
        img_io = sync_generate_banner(raw_data)
        
        return send_file(
            img_io,
            mimetype='image/png',
            as_attachment=False,
            download_name=f'banner_{target}.png'
        )
    except Exception as e:
        return jsonify({'error': str(e)[:300]}), 500

@app.route('/api/info', methods=['GET'])
def api_info():
    uid_str = request.args.get('uid', '').strip()
    if not uid_str or not uid_str.isdigit():
        return jsonify({'error': 'Invalid uid'}), 400
    target = int(uid_str)
    try:
        show_fields = player_show(target)
        account_fields = account_info(target)
        show = parse_show(show_fields); acct = parse_account(account_fields)
        
        # Format response with URLs
        avatar_id = show.get('avatar') or acct.get('avatar')
        banner_id = show.get('banner_id') or acct.get('banner_id')
        title_id = show.get('title') or acct.get('title')
        
        response = {
            'uid': target,
            'nickname': show.get('nickname') or acct.get('nickname'),
            'level': show.get('level') or acct.get('level'),
            'region': show.get('region') or acct.get('region'),
            'avatar_id': avatar_id,
            'avatar_url': _img(avatar_id),
            'banner_id': banner_id,
            'banner_url': _img(banner_id),
            'title_id': title_id,
            'title_url': _img(title_id),
            'clan': show.get('clan', {}),
            'likes': show.get('likes') or acct.get('likes'),
            'last_seen': show.get('last_seen') or acct.get('last_seen'),
            'created': show.get('created') or acct.get('created'),
            'version': show.get('version') or acct.get('version'),
        }
        
        return jsonify(response)
    except Exception as e:
        return jsonify({'error': str(e)[:300]}), 500

if __name__ == '__main__':
    init_session()
    app.run(host='0.0.0.0', port=5001, threaded=True)
else:
    _init_check()
