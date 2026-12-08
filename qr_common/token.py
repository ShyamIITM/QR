"""Shared token logic. Admin and public backends must use the SAME QR_SECRET_KEY."""
import base64
import hashlib
import hmac
import os
import time

WINDOW_SECONDS = 60
GRACE_SECONDS = 5


class TokenError(Exception):
    def __init__(self, status: int, detail: str):
        self.status, self.detail = status, detail


def _secret() -> bytes:
    key = os.environ.get("QR_SECRET_KEY", "").encode()
    if len(key) < 32:
        raise RuntimeError("QR_SECRET_KEY must be set (>=32 chars)")
    return key


def current_window(t: float | None = None) -> int:
    return int((t if t is not None else time.time()) // WINDOW_SECONDS)


def sign(session_id: str, window: int) -> str:
    mac = hmac.new(_secret(), f"{session_id}|{window}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def valid_session_id(session_id: str) -> bool:
    return 1 <= len(session_id) <= 64 and all(c.isalnum() or c in "-_" for c in session_id)


def make_payload(session_id: str) -> tuple[str, int]:
    """Returns (qr_content, seconds_until_it_changes)."""
    w = current_window()
    expires_in = (w + 1) * WINDOW_SECONDS - int(time.time())
    return f"{session_id}.{w}.{sign(session_id, w)}", expires_in


def verify_payload(payload: str) -> tuple[str, int]:
    """Returns (session_id, window) or raises TokenError."""
    try:
        session_id, w_str, sig = payload.rsplit(".", 2)
        w = int(w_str)
    except ValueError:
        raise TokenError(400, "Malformed QR code")
    if not valid_session_id(session_id):
        raise TokenError(400, "Malformed QR code")
    now = time.time()
    cur = current_window(now)
    in_grace = w == cur - 1 and (now % WINDOW_SECONDS) < GRACE_SECONDS
    if w != cur and not in_grace:
        raise TokenError(410, "QR code expired")
    if not hmac.compare_digest(sig, sign(session_id, w)):
        raise TokenError(401, "Invalid QR code")
    return session_id, w
