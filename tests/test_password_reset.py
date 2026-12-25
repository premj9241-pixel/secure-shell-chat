import re

from fastapi.testclient import TestClient

import app as chat_app
from tests.test_api import setup_test_db


def test_password_reset_changes_password_revokes_sessions_and_preserves_public_key(tmp_path, monkeypatch, capsys):
    client = setup_test_db(tmp_path, monkeypatch)
    monkeypatch.setenv("SSC_PASSWORD_RESET_CONSOLE", "true")

    # Store a placeholder public-key record to verify password reset does not alter it.
    with chat_app.db_conn() as conn:
        conn.execute(
            "UPDATE users SET public_key_json = ? WHERE email = ?",
            ('{"kty":"RSA","n":"test-public-key","e":"AQAB"}', "admin@test.example"),
        )

    assert client.post("/api/login", json={
        "email": "admin@test.example", "password": "a-long-demo-password"
    }).status_code == 200
    assert client.get("/api/me").status_code == 200

    requested = client.post("/api/password-reset/request", json={"email": "admin@test.example"})
    assert requested.status_code == 200
    assert "If an active account" in requested.json()["message"]
    output = capsys.readouterr().out
    match = re.search(r"One-time code for admin@test\.example: ([A-Za-z0-9_-]+)", output)
    assert match, output
    code = match.group(1)

    changed = client.post("/api/password-reset/confirm", json={
        "email": "admin@test.example",
        "code": code,
        "new_password": "a-new-secure-password-123",
    })
    assert changed.status_code == 200
    assert "encryption key was not changed" in changed.json()["message"]

    # Existing sessions are invalidated after a successful password reset.
    assert client.get("/api/me").status_code == 401
    assert client.post("/api/login", json={
        "email": "admin@test.example", "password": "a-long-demo-password"
    }).status_code == 401
    assert client.post("/api/login", json={
        "email": "admin@test.example", "password": "a-new-secure-password-123"
    }).status_code == 200

    with chat_app.db_conn() as conn:
        row = conn.execute("SELECT public_key_json FROM users WHERE email = ?", ("admin@test.example",)).fetchone()
    assert row["public_key_json"] == '{"kty":"RSA","n":"test-public-key","e":"AQAB"}'

    # The same reset code cannot be reused.
    reused = client.post("/api/password-reset/confirm", json={
        "email": "admin@test.example",
        "code": code,
        "new_password": "another-new-password-123",
    })
    assert reused.status_code == 400


def test_password_reset_request_does_not_reveal_unknown_email(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    response = client.post("/api/password-reset/request", json={"email": "nobody@test.example"})
    assert response.status_code == 200
    assert "If an active account" in response.json()["message"]


def test_password_reset_requires_minimum_password_length(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    response = client.post("/api/password-reset/confirm", json={
        "email": "admin@test.example", "code": "x" * 24, "new_password": "short"
    })
    assert response.status_code == 422
