#!/usr/bin/env python3
import sys, json, urllib.request, urllib.error, base64, hashlib, hmac, os, gzip, ssl
from flask import Flask, request, jsonify, Response
from Crypto.Cipher import AES as AES_Cipher
from google.protobuf import json_format

from proto import AccountPersonalShow_pb2

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

AES_KEY = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
AES_IV  = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
MSDK_IP = os.environ.get('MSDK_IP', '') or '3.6.245.111'
ACCOUNT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'account.json')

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

def gallery_info(target_uid):
    body = _pack(1, 0, _varint(target_uid)) + _pack(3, 2, _session['acc']['open_id'].encode())
    return _req_raw('GetPlayerGalleryShowInfo', body)

def _ts(v):
    import datetime
    return datetime.datetime.fromtimestamp(v).strftime('%Y-%m-%d %H:%M') if isinstance(v, int) and v > 1700000000 else None

def _s(v):
    return v.decode('utf-8', errors='ignore') if isinstance(v, bytes) else ''

CDN_URL = 'https://cdn.jsdelivr.net/gh/ShahGCreator/icon@main/PNG'

def _img(item_id):
    if not item_id: return None
    try:
        iid = int(str(item_id).lstrip('0'))
        if iid < 100: return None
        return f'{CDN_URL}/{iid}.png'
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

def _sv(val):
    return str(val) if val else "0"

def _imgs(ids):
    if not isinstance(ids, list): return []
    return [_img(i) for i in ids if _img(i)]

def _add_urls(d, *keys):
    r = {}
    for k in keys:
        v = d.get(k)
        if isinstance(v, list):
            r[k] = v
            r[f'{k}Urls'] = _imgs(v)
        else:
            r[k] = v
            if isinstance(v, int) and v > 100:
                r[f'{k}Url'] = _img(v) or ''
    return r

def format_response(show, acct):
    def pick(k):
        v = show.get(k) or acct.get(k)
        return v if v else 0
    avatar_id = pick('avatar')
    banner_id = pick('banner_id')
    outfit_ids = show.get('outfit', [])
    weapon_ids = show.get('weapon_ids', [])
    skill_ids = show.get('skills', [])
    basic = {
        'AccountAvatarId':   _sv(avatar_id),
        'AccountBPBadges':   _sv(pick('badge_cnt')),
        'AccountBPID':       _sv(pick('badge_id')),
        'AccountBannerId':   _sv(banner_id),
        'AccountCreateTime': _sv(pick('created')),
        'AccountEXP':        _sv(pick('exp')),
        'AccountLastLogin':  _sv(pick('last_seen')),
        'AccountLevel':      _sv(pick('level')),
        'AccountLikes':      _sv(pick('likes')),
        'AccountName':       show.get('nickname') or acct.get('nickname') or 'Unknown',
        'AccountRegion':     show.get('region') or acct.get('region') or 'Unknown',
        'AccountSeasonId':   _sv(pick('season_id')),
        'AccountType':       _sv(pick('account_type')),
        'AvatarUrl':         _img(avatar_id) or '',
        'BannerUrl':         _img(banner_id) or '',
        'BrMaxRank':         _sv(pick('br_rank')),
        'BrRankPoint':       _sv(pick('br_points')),
        'CsMaxRank':         _sv(pick('cs_rank')),
        'CsRankPoint':       _sv(pick('cs_points')),
        'EquippedWeapon':    weapon_ids,
        'WeaponUrls':        _imgs(weapon_ids),
        'ReleaseVersion':    show.get('version') or acct.get('version') or 'OB54',
        'ShowBrRank':        _sv(pick('show_br_rank')),
        'ShowCsRank':        _sv(pick('show_cs_rank')),
        'Title':             _sv(pick('title')),
        'HasElitePass':      _sv(pick('has_elite_pass')),
        'IsDeleted':         _sv(pick('is_deleted')),
        'PeriodicRank':      _sv(pick('periodic_rank')),
        'PeriodicRankPoints': _sv(pick('periodic_rank_points')),
        'BrPeakRankPos':     _sv(pick('peak_rank_pos')),
        'CsPeakRankPos':     _sv(pick('cs_peak_rank_pos')),
    }
    clan = show.get('clan') or {}
    guild = {
        'GuildCapacity': _sv(clan.get('capacity')),
        'GuildID':       _sv(clan.get('id')),
        'GuildLevel':    _sv(clan.get('level')),
        'GuildMember':   _sv(clan.get('members')),
        'GuildName':     clan.get('name', 'No Guild'),
        'GuildOwner':    _sv(clan.get('owner_id')),
        'HonorPoint':    _sv(clan.get('honor_points')),
    }

    pet = show.get('pet')
    cap = show.get('captain')
    credit = show.get('credit_score')
    social = show.get('social')
    dc = show.get('diamond_cost')

    if pet:
        pet['PetIdUrl'] = _img(pet.get('id')) or ''
        pet['SkinUrl'] = _img(pet.get('skinId')) or ''
        pet['SkillUrl'] = _img(pet.get('selectedSkillId')) or ''
    if cap:
        cap['AvatarUrl'] = _img(cap.get('headPic')) or ''
        cap['BannerUrl'] = _img(cap.get('bannerId')) or ''
        cap['WeaponUrls'] = _imgs(cap.get('weaponSkinShows', []))
    result = {
        'DEVELOPER': 'Tofazzal Hossain',
        'AccountInfo': basic,
        'AccountProfileInfo': {
            'EquippedOutfit': outfit_ids,
            'OutfitUrls': _imgs(outfit_ids),
            'EquippedSkills': skill_ids,
        },
        'GuildInfo': guild,
        'PetInfo': pet,
        'CaptainInfo': cap,
        'CreditScoreInfo': credit,
        'SocialInfo': social,
        'DiamondCostRes': dc,
        'ExtraInfo': show.get('basic_raw', {}),
        'ProfileExtra': show.get('profile_raw', {}),
    }
    return {k: v for k, v in result.items() if v is not None and v != {}}

_RANK_BR = [
    (1000, 1099, 'Bronze', 'I'),
    (1100, 1199, 'Bronze', 'II'),
    (1200, 1299, 'Bronze', 'III'),
    (1300, 1399, 'Silver', 'I'),
    (1400, 1499, 'Silver', 'II'),
    (1500, 1599, 'Silver', 'III'),
    (1600, 1724, 'Gold', 'I'),
    (1725, 1849, 'Gold', 'II'),
    (1850, 1974, 'Gold', 'III'),
    (1975, 2099, 'Gold', 'IV'),
    (2100, 2224, 'Platinum', 'I'),
    (2225, 2349, 'Platinum', 'II'),
    (2350, 2474, 'Platinum', 'III'),
    (2475, 2599, 'Platinum', 'IV'),
    (2600, 2749, 'Diamond', 'I'),
    (2750, 2899, 'Diamond', 'II'),
    (2900, 3049, 'Diamond', 'III'),
    (3050, 3199, 'Diamond', 'IV'),
    (3200, 3599, 'Heroic', 'I'),
    (3600, 3999, 'Heroic', 'II'),
    (4000, 4399, 'Heroic', 'III'),
    (4400, 4999, 'Elite Heroic', ''),
    (5000, 5999, 'Master', ''),
    (6000, 7999, 'Elite Master', ''),
    (8000, 99999, 'Grandmaster', ''),
]

_CS_TIERS = ['Bronze', 'Silver', 'Gold', 'Platinum', 'Diamond', 'Heroic', 'Elite Heroic', 'Master', 'Elite Master', 'Grandmaster']
_ROMAN = ['', 'I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX']

def _rank_name(points, tier='br'):
    if not points or points <= 0: return 'Unranked'
    pts = int(points)
    if pts > 99999: return 'Unranked'
    if tier == 'br':
        if pts < 1000: return f'Unranked ({pts})'
        table = _RANK_BR
        for lo, hi, name, sub in table:
            if lo <= pts <= hi:
                label = f'{name} {sub}' if sub else name
                return f'{label} ({pts})'
        return f'Grandmaster ({pts})'
    if pts < 10: return 'Bronze'
    idx = (pts // 10) - 1
    stars = pts // 10
    sub = _ROMAN[pts % 10] if 1 <= (pts % 10) <= 4 else ''
    name = _CS_TIERS[idx] if idx < len(_CS_TIERS) else 'Grandmaster'
    label = f'{name} {sub}' if sub else name
    return f'{label} ({stars} Star)'

SKILL_NAMES = {
    16: 'Maxim (Passive)', 706: 'Moco Enigma (Passive)', 4806: 'Clint (Active)',
    606: 'Misha (Passive)', 1206: 'Wukong (Active)', 8: 'Awakening', 1: 'Slot 1',
    2: 'Slot 2', 3: 'Slot 3', 4: 'Slot 4',
}

BATTLE_TAG_NAMES = {
    'PlayerBattleTagID_MELEE': 'Battle Card - Under the Eclipse',
    'PlayerBattleTagID_SNIPER': 'Battle Card - Sniper',
    'PlayerBattleTagID_AMBUSH': 'Battle Card - Ambush',
    'PlayerBattleTagID_DOMINATION': 'Battle Card - Domination',
    'PlayerBattleTagID_LEADER': 'Battle Card - Leader',
    'PlayerBattleTagID_BESTPARTNER': 'Battle Card - Best Partner',
    'PlayerBattleTagID_RAMPAGE': 'Battle Card - Rampage',
    'PlayerBattleTagID_PEACEMAKER': 'Battle Card - Peacemaker',
    'PlayerBattleTagID_SHORTSTOP': 'Battle Card - Shortstop',
    'PlayerBattleTagID_UNCROWN': 'Battle Card - Uncrown',
}

def _fmt_ts(ts):
    if not ts or ts == '0': return None
    import datetime
    try: return datetime.datetime.fromtimestamp(int(ts)).strftime('%d %B %Y at %I:%M:%S %p (IST)')
    except: return str(ts)

def _skill_name(sid):
    if sid in (8, 1, 2, 3, 4): return None
    return SKILL_NAMES.get(sid, f'Skill ID {sid}')

def _is_prime(at):
    return 'Prime' if at and int(at) > 0 else 'Free'

def format_pretty_response(show, acct, uid_val=0):
    def pick(k):
        v = show.get(k) or acct.get(k)
        return v if v else 0

    basic = show
    social = show.get('social') or {}
    pet = show.get('pet')
    cap = show.get('captain')
    credit = show.get('credit_score') or {}
    clan = show.get('clan') or {}
    outfit_ids = show.get('outfit', [])
    weapon_ids = show.get('weapon_ids', [])
    skill_ids = show.get('skills', [])
    avatar_id = pick('avatar')
    banner_id = pick('banner_id')

    active_skills = []
    i = 0
    while i < len(skill_ids):
        if i + 1 < len(skill_ids) and skill_ids[i] == 8:
            active_skills.append(f'{SKILL_NAMES.get(skill_ids[i+1], str(skill_ids[i+1]))} (Awakened)')
            i += 2
        elif skill_ids[i] in (1,2,3,4):
            i += 1
        else:
            name = SKILL_NAMES.get(skill_ids[i], f'Skill {skill_ids[i]}')
            active_skills.append(name)
            i += 1

    return {
        'DEVELOPER': 'Tofazzal Hossain',
        'BasicInformation': {
            'PrimeLevel': _is_prime(pick('account_type')),
            'Name': show.get('nickname') or acct.get('nickname') or 'Unknown',
            'NameUrl': _img(avatar_id) or '',
            'UID': uid_val,
            'Level': f'{pick("level")} (Exp: {pick("exp")})',
            'Region': show.get('region') or acct.get('region') or 'Unknown',
            'Likes': pick('likes'),
            'HonorScore': credit.get('creditScore', 0),
            'CelebrityStatus': 'True' if pick('has_elite_pass') else 'False',
            'TitleID': pick('title'),
            'TitleUrl': _img(pick('title')) or '',
            'Signature': social.get('signature', 'Not Found'),
        },
        'ActivityInformation': {
            'MostRecentOB': show.get('version') or acct.get('version') or 'Unknown',
            'BooyahPass': 'Premium' if pick('has_elite_pass') else 'Basic',
            'CurrentBpBadges': pick('badge_cnt'),
            'BrRank': _rank_name(pick('br_points'), 'br'),
            'CsRank': _rank_name(pick('cs_points'), 'cs'),
            'Gender': social.get('gender', 'Unknown').replace('Gender_', ''),
            'ShowRank': social.get('rankShow', 'Unknown').replace('RankShow_', ''),
            'ShowBrRank': 'True' if pick('show_br_rank') else 'False',
            'ShowCsRank': 'True' if pick('show_cs_rank') else 'False',
            'Language': social.get('language', 'Unknown').replace('Language_', ''),
            'CreatedAt': _fmt_ts(pick('created')),
            'LastLogin': _fmt_ts(pick('last_seen')),
        },
        'OverviewInformation': {
            'AvatarID': avatar_id,
            'AvatarUrl': _img(avatar_id) or '',
            'BannerID': banner_id,
            'BannerUrl': _img(banner_id) or '',
            'EquippedWeapons': weapon_ids,
            'WeaponUrls': _imgs(weapon_ids),
            'EquippedOutfits': outfit_ids,
            'OutfitUrls': _imgs(outfit_ids),
            'EquippedSkills': [s for s in active_skills if s],
            'EquippedBattleCard': BATTLE_TAG_NAMES.get((social.get('battleTag') or [None])[0] if isinstance(social.get('battleTag'), list) else None, 'Not Found'),
            'EquippedBattleTag': social.get('battleTag', []),
        },
        'PetDetails': {
            'Equipped': 'Yes' if pet and pet.get('isSelected') else 'No',
            'PetName': pet.get('name', 'N/A') if pet else 'N/A',
            'PetID': pet.get('id', 0) if pet else 0,
            'PetIDUrl': _img(pet.get('id')) if pet else '',
            'PetSkinID': pet.get('skinId', 0) if pet else 0,
            'PetSkinUrl': _img(pet.get('skinId')) if pet else '',
            'PetSkillID': pet.get('selectedSkillId', 0) if pet else 0,
            'PetSkillUrl': _img(pet.get('selectedSkillId')) if pet else '',
            'PetExp': pet.get('exp', 0) if pet else 0,
            'PetLevel': pet.get('level', 0) if pet else 0,
        } if pet else {'Equipped': 'No'},
        'GuildInformation': {
            'GuildName': clan.get('name', 'No Guild'),
            'GuildID': clan.get('id', 0),
            'GuildLevel': clan.get('level', 0),
            'LiveMembers': f'{clan.get("members", 0)}/{clan.get("capacity", 0)}',
            'LeaderInformation': {
                'LeaderName': cap.get('nickname', 'N/A') if cap else 'N/A',
                'LeaderUID': cap.get('accountId', 0) if cap else 0,
                'LeaderLevel': f'{cap.get("level", 0)} (Exp: {cap.get("exp", 0)})' if cap else 'N/A',
                'LeaderRegion': cap.get('region', 'N/A') if cap else 'N/A',
                'LeaderAvatarUrl': _img(cap.get('headPic')) if cap else '',
                'LeaderBannerUrl': _img(cap.get('bannerId')) if cap else '',
                'LeaderBooyahPass': 'Premium' if cap and cap.get('hasElitePass') else 'Basic',
                'LeaderCreatedAt': _fmt_ts(cap.get('createAt')) if cap else 'N/A',
                'LeaderLastLogin': _fmt_ts(cap.get('lastLoginAt')) if cap else 'N/A',
                'LeaderMostRecentOB': cap.get('releaseVersion', 'N/A') if cap else 'N/A',
                'LeaderBrRank': _rank_name(cap.get('rankingPoints', 0) if cap else 0, 'br'),
                'LeaderCsRank': _rank_name(cap.get('csRankingPoints', 0) if cap else 0, 'cs'),
            } if cap else {'LeaderName': 'N/A'},
        } if clan.get('name') else {'GuildName': 'No Guild'},
    }

def _parse_extra(e):
    if not isinstance(e, bytes) or len(e) < 2: return {}
    ex = _msg(e)
    r = {'region': _s(ex.get(1)), 'level': ex.get(2), 'rank': ex.get(3),
         'max_level': ex.get(4), 'friend_id': ex.get(5), 'item_id': ex.get(6),
         'item_extra_id': ex.get(7), 'value': ex.get(8), 'key': _s(ex.get(9)),
         'expire_time': ex.get(10), 'leaderboard_id': ex.get(11),
         'weapon_id': ex.get(12), 'title_cfg_id': ex.get(13)}
    if r.get('item_id'): r['item_url'] = _img(r['item_id'])
    if r.get('weapon_id'): r['weapon_url'] = _img(r['weapon_id'])
    return r

def _parse_gallery_show_info(data):
    sub = _each_field(data)
    info_type = None; items = []
    for fn, _, v in sub:
        if fn == 1: info_type = v
        elif fn == 2 and isinstance(v, bytes):
            si = _msg(v)
            item = {'type': si.get(1), 'sub_type': si.get(2), 'is_extra': si.get(3),
                    'position_x': si.get(4), 'position_y': si.get(5),
                    'extra_info': _parse_extra(si.get(6))}
            items.append(item)
    return {'info_type': info_type, 'items': items}

def parse_gallery(raw):
    fields = _each_field(raw)
    left = []; right = []
    version = None
    for fn, wt, v in fields:
        if fn == 1: version = v
        elif fn == 2: left.append(_parse_gallery_show_info(v))
        elif fn == 3: right.append(_parse_gallery_show_info(v))
    return {'version': version, 'left': left, 'right': right}

@app.route('/')
def index():
    return 'FF UID TO INFO API. Usage: /api?uid=UID'

@app.route('/api/auth/grant', methods=['POST'])
def auth_grant():
    data = request.get_json(silent=True) or {}
    uid = data.get('uid', request.args.get('uid'))
    pw = data.get('password', request.args.get('password'))
    if not uid or not pw:
        return jsonify({'success': False, 'error': 'uid and password required'}), 400
    try:
        t = msdk('https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant',
                 {'client_id': 100067, 'client_secret': CLIENT_SECRET, 'client_type': 2,
                  'password': pw, 'response_type': 'token', 'uid': uid})
        return jsonify({'success': True, 'data': t.get('data', {})})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)[:300]}), 500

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
        mode = request.args.get('mode', 'simple')
        if mode == 'full':
            body = json.dumps(format_pretty_response(show, acct, target), sort_keys=False, ensure_ascii=False)
        else:
            body = json.dumps(format_response(show, acct), sort_keys=False, ensure_ascii=False)
        return Response(body, mimetype='application/json')
    except Exception as e:
        return jsonify({'error': str(e)[:300]}), 500

if __name__ == '__main__':
    init_session()
    app.run(host='0.0.0.0', port=5001, threaded=True)
else:
    _init_check()
