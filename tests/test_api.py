import importlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

import app as chat_app


def setup_test_db(tmp_path, monkeypatch):
    monkeypatch.setattr(chat_app, "DB_PATH", tmp_path / "test_chat.db")
    chat_app._login_attempts.clear()
    chat_app.init_db()
    with chat_app.db_conn() as conn:
        org_id = conn.execute(
            "INSERT INTO organizations(name, created_at) VALUES (?, ?)",
            ("Test Company", chat_app.iso()),
        ).lastrowid
        admin_hash = chat_app.password_hasher.hash("a-long-demo-password")
        conn.execute(
            "INSERT INTO users(org_id, email, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)",
            (org_id, "admin@test.example", admin_hash, chat_app.iso()),
        )
    return TestClient(chat_app.app)


def test_login_sets_http_only_session_cookie(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    response = client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"})
    assert response.status_code == 200
    cookie = response.headers.get("set-cookie", "")
    assert "ssc_session=" in cookie
    assert "httponly" in cookie.lower()
    assert "samesite=strict" in cookie.lower()
    assert client.get("/api/me").json()["role"] == "admin"


def test_bad_login_does_not_authenticate(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    response = client.post("/api/login", json={"email": "admin@test.example", "password": "wrong-password"})
    assert response.status_code == 401
    assert client.get("/api/me").status_code == 401


def test_admin_invitation_is_single_use(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    invite_response = client.post("/api/invites", json={"expires_hours": 24})
    assert invite_response.status_code == 200
    token = invite_response.json()["invite_token"]
    register = client.post("/api/register", json={"email": "member@test.example", "password": "another-long-password", "invite_token": token})
    assert register.status_code == 200
    reused = client.post("/api/register", json={"email": "second@test.example", "password": "another-long-password", "invite_token": token})
    assert reused.status_code == 400


def test_non_admin_cannot_create_invite(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"})
    token = client.post("/api/invites", json={"expires_hours": 24}).json()["invite_token"]
    client.post("/api/logout", json={})
    client.post("/api/register", json={"email": "member@test.example", "password": "another-long-password", "invite_token": token})
    client.post("/api/login", json={"email": "member@test.example", "password": "another-long-password"})
    response = client.post("/api/invites", json={"expires_hours": 24})
    assert response.status_code == 403


def test_security_headers_present(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
