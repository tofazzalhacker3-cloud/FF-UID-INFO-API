## Objective
- Maintain a Python Flask API at `/home/tofazzal/FF_UID_TO_INFO/` that converts Free Fire UID to player info (nickname, level, rank, avatar, banner, clan, equipment, gallery, likes, etc.)

## Important Details
- AES key: `Yg&tc%DEuh6%Zc^8`, IV: `6oyZDr22E3ychjM%` (base64 `WWcmdGMlREV1aDYlWmNeOA==` / `Nm95WkRyMjJFM3ljaGpNJQ==`)
- MSDK client_id: `100067`, client_secret: `2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3`
- MSDK signature = HMAC-SHA256 of compact JSON body with client_secret
- Flow: create fresh guest → MajorRegister → MajorLogin → reuse same JWT for all subsequent lookups (lazy init on first request)
- GetPlayerPersonalShow works only when sending **field 1** (account_id) — using field 3 was the root cause of `BR_ACCOUNT_NOT_FOUND`
- Live capture MajorRegister fields: field15=`"en"`, field16=`2`, field20=`"2.127.11"`, field21=`1` — these are used in `app.py`
- GetPlayerPersonalShow response field 1 is `AccountInfoBasic` containing: nickname(3), region(5), level(6), likes(7), banner_id(11), avatar/head_pic(12), br_rank(14), br_points(15), cs_rank(18), cs_points(19), season_level(20), last_login_at(24), clan_id(38), create_at(44), release_version(50)
- GetPlayerPersonalShow response field 2 contains equipment data: avatar_id(1), equip_level(3), slot(5) with `{type, id}`
- GetAccountInfoByAccountID returns same AccountInfoBasic structure
- GetPlayerGalleryShowInfo (`GET /api/gallery?uid=UID`) returns player's profile gallery showcase items (left/right panels with stats, weapons, titles, etc.) — request uses field1=account_id + field3=open_id as access_token; response parsed via `parse_gallery_show_item` / `parse_gallery_extra` for item type, sub_type, position, extra_info (region, level, rank, item_id, weapon_id, title_cfg_id, etc.)
- LikeProfile endpoint confirmed dead stub (200/0B, no like processed) — not being used
- MSDK domain `ffmconnect.ppmainecoonghj.com` has intermittent DNS; fallback IP `3.6.245.111` with `Host` header override
- Live captured MajorLogin (GetLoginData) has field26=`"BD"`, field90=`"Dhaka"`, field91=`"C"`, field103=`1` — not yet added to MajorLogin rebuild

## Work State
### Completed
- Created `/home/tofazzal/FF_UID_TO_INFO/` with `app.py`, `requirements.txt`, `vercel.json`
- `GET /api?uid=UID` returns all player data in clean JSON (no raw protobuf)
- `GET /api/gallery?uid=UID` returns player gallery showcase (left/right items with extra info)
- Decoded all meaningful fields: nickname, level, region, likes, match_likes, avatar, banner_id, br/cs rank & points, season_level, clan_id, equip_level, equip_slots, version, last_seen, created
- Lazy session init eliminates startup DNS failures
- Equipment slot parsing: `{type: 3, id: 4106}` (gun skin slot with item ID)
- Gallery parsing: items with type, sub_type, position, extra_info (level, rank, item_id, weapon_id, title_cfg_id, etc.)
- Flask server starts with `python3 app.py` (port 5001, threaded)

### Active
- (none)

### Blocked
- DNS for `ffmconnect.ppmainecoonghj.com` intermittently fails; fallback IP `3.6.245.111` works when used
- Gallery items empty for target player — may need a player with gallery configured to test fully
- No name mapping for avatar/banner/equipment/gallery item IDs — only numeric IDs returned
- Pet list (`GetPetList`) returns empty — may need different request format or player with pets

## Next Move
1. Test gallery with a player known to have gallery items configured
2. Add field26/90/91/103 to MajorLogin rebuild if JWT starts failing
3. Deploy to Vercel

## Relevant Files
- `/home/tofazzal/FF_UID_TO_INFO/app.py` — Flask API with full guest auth + player info + gallery pipeline
- `/home/tofazzal/FF_UID_TO_INFO/requirements.txt` — `flask>=3.0`, `pycryptodome>=3.0`
- `/home/tofazzal/FF_UID_TO_INFO/vercel.json` — Vercel deployment config pointing to app.py
- `/home/tofazzal/FF_LikeTool/like_profile.py` — older standalone liker script (superseded by UID_TO_INFO)
- `/home/tofazzal/Downloads/Telegram Desktop/GetLoginData` — live captured MajorLogin (928B) with BD region fields
- `/home/tofazzal/Downloads/Telegram Desktop/GetPlayerGalleryShowInfo` — live captured gallery request (80B AES, 72B plain) with field1=account_id, field3=access_token hex
