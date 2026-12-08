import os
os.environ.setdefault("QR_SECRET_KEY", "x" * 48)
os.environ.setdefault("QR_ADMIN_API_KEY", "adminkey1234567890")
from fastapi import FastAPI
from fastapi.testclient import TestClient
from admin_qr.router import router as admin_router
from public_scanner.router import router as public_router
from qr_common.token import current_window, sign

admin = TestClient(FastAPI(routes=admin_router.routes))
public = TestClient(FastAPI(routes=public_router.routes))
ADMIN = {"X-API-Key": "adminkey1234567890"}

def token():
    return admin.get("/qr/class1/token", headers=ADMIN).json()["payload"]

def scan(p, user):
    return public.post("/scan", json={"payload": p}, headers={"X-User-Id": user}).status_code

def test_admin_auth():
    assert admin.get("/qr/class1", headers={"X-API-Key": "wrong-key-123456"}).status_code == 403

def test_png():
    r = admin.get("/qr/class1", headers=ADMIN)
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"

def test_valid_then_replay():
    p = token()
    assert scan(p, "alice") == 200
    assert scan(p, "alice") == 409

def test_tampered():
    assert scan(token()[:-2] + "xx", "bob") == 401

def test_expired():
    w = current_window() - 3
    assert scan(f"class1.{w}.{sign('class1', w)}", "bob") == 410

def test_malformed():
    assert scan("garbage", "bob") == 400
