"""ADMIN backend: generates the rotating QR code. Mount with app.include_router(router)."""
import hmac
import io
import os

import qrcode
from fastapi import APIRouter, Depends, Header, HTTPException, Response

from qr_common.token import make_payload, valid_session_id


def require_admin(x_api_key: str = Header(...)):
    # Replace with the admin backend's real auth if it already has one.
    expected = os.environ.get("QR_ADMIN_API_KEY", "")
    if len(expected) < 16 or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(403, "Forbidden")


router = APIRouter(prefix="/qr", tags=["qr-admin"], dependencies=[Depends(require_admin)])


def _check(session_id: str) -> str:
    if not valid_session_id(session_id):
        raise HTTPException(400, "Invalid session id")
    return session_id


@router.get("/{session_id}/token")
def get_token(session_id: str):
    payload, expires_in = make_payload(_check(session_id))
    return {"payload": payload, "expires_in": expires_in}


@router.get("/{session_id}")
def get_qr(session_id: str):
    payload, expires_in = make_payload(_check(session_id))
    buf = io.BytesIO()
    qrcode.make(payload).save(buf, format="PNG")
    return Response(buf.getvalue(), media_type="image/png",
                    headers={"Cache-Control": "no-store", "X-Expires-In": str(expires_in)})
