# Rotating QR module

A QR code that changes every 60 seconds and an in-app scanner check. It is split for the two backends:

| Folder | Goes to | What it does |
|---|---|---|
| `admin_qr/` | **Admin backend team** | Makes the QR code that changes every minute |
| `public_scanner/` | **Public backend team** | Checks the code the app's built-in scanner reads |
| `qr_common/` | **Both teams** (copy into both) | Shared signing and verification logic |

The two backends never call each other. They only need the **same `QR_SECRET_KEY`**.

## How it works
QR content = `session_id.window.HMAC-SHA256(QR_SECRET_KEY, "session_id|window")`, where `window = unix_time // 60`.
- The code cannot be forged without the secret key, and the signature is compared in constant time.
- A code is valid only in its own minute, plus 5 seconds of grace at the rollover.
- Each user can redeem a code once (replay protection). Each user is limited to 10 scan attempts a minute.

## Admin backend
```python
from admin_qr.router import router as qr_router
app.include_router(qr_router)
```
- `GET /qr/{session_id}`: PNG image. The `X-Expires-In` header gives the seconds until it changes; refresh the image then.
- `GET /qr/{session_id}/token`: `{"payload", "expires_in"}`, if the frontend draws the QR code itself.
- Protected by the `X-API-Key` header (`QR_ADMIN_API_KEY`). Replace `require_admin()` with your admin auth if you have one.

## Public backend
```python
from public_scanner.router import router as scan_router
app.include_router(scan_router)
```
- `POST /scan` with body `{"payload": "<text the scanner read>"}`
- Responses: 200 ok, 400 malformed, 401 forged, 409 already scanned, 410 expired, 429 too many attempts.

## ⚠️ Must do before production
1. **Public:** replace `current_user()` in `public_scanner/router.py`. It is a placeholder that trusts the `X-User-Id` header, which anyone can fake. Use your real login (JWT or session).
2. **Public:** add your business logic at the `TODO` in `/scan` (for example, mark attendance).
3. If you run more than one server process, move `_used` and `_attempts` to Redis or a DB.
4. Use HTTPS. Keep `QR_SECRET_KEY` in env or a secrets manager, never in git.

## Setup
```bash
pip install -r requirements.txt
python -c "import secrets;print(secrets.token_urlsafe(48))"   # -> QR_SECRET_KEY (same on both)
python -c "import secrets;print(secrets.token_urlsafe(24))"   # -> QR_ADMIN_API_KEY (admin only)
```

## Tests
```bash
pip install pytest httpx && pytest
```
