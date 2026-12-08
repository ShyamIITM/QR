"""PUBLIC backend: verifies what the in-app scanner read. Mount with app.include_router(router)."""
import secrets
import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from qr_common.token import WINDOW_SECONDS, TokenError, verify_payload

SCAN_RATE_LIMIT = 10  # attempts per user per minute

# In-memory; move to Redis/DB if running more than one process.
_used: dict[tuple[str, str, int], float] = {}
_attempts: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()


def current_user(x_user_id: str = Header(...)) -> str:
    # !!! PLACEHOLDER — replace with the public backend's real auth (JWT/session).
    # A raw header can be faked by anyone.
    return x_user_id


router = APIRouter(tags=["qr-public"])


class ScanIn(BaseModel):
    payload: str = Field(..., max_length=256)


@router.post("/scan")
def scan(body: ScanIn, user: str = Depends(current_user)):
    now = time.time()
    with _lock:
        q = _attempts[user]
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= SCAN_RATE_LIMIT:
            raise HTTPException(429, "Too many attempts")
        q.append(now)
    try:
        session_id, w = verify_payload(body.payload)
    except TokenError as e:
        raise HTTPException(e.status, e.detail)
    with _lock:
        for k in [k for k, exp in _used.items() if exp < now]:
            del _used[k]
        key = (user, session_id, w)
        if key in _used:
            raise HTTPException(409, "Already scanned")
        _used[key] = now + 3 * WINDOW_SECONDS
    # TODO: business logic (e.g. mark attendance for `user` in `session_id`)
    return {"ok": True, "user": user, "session_id": session_id, "scan_id": secrets.token_hex(8)}
