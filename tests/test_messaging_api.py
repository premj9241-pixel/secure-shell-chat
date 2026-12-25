import base64

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import app as chat_app
from test_api import setup_test_db


def b64url_int(number: int) -> str:
    size = (number.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(number.to_bytes(size, "big")).decode().rstrip("=")


def test_ciphertext_message_flow_and_per_user_wrapped_key(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    admin_login = client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"})
    assert admin_login.status_code == 200
    admin = client.get("/api/me").json()

    invite = client.post("/api/invites", json={"expires_hours": 24}).json()["invite_token"]
    created = client.post("/api/register", json={
        "email": "member@test.example", "password": "another-long-password", "invite_token": invite
    }).json()
    member_id = created["user_id"]

    def make_key_request():
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        numbers = private_key.public_key().public_numbers()
        return {"public_key": {"kty": "RSA", "n": b64url_int(numbers.n), "e": b64url_int(numbers.e)}}

    # Register a valid public key for the admin.
    assert client.post("/api/keys", json=make_key_request()).status_code == 200
    # Register the member's public key by authenticating as the member.
    client.post("/api/logout", json={})
    assert client.post("/api/login", json={"email": "member@test.example", "password": "another-long-password"}).status_code == 200
    member = client.get("/api/me").json()
    assert client.post("/api/keys", json=make_key_request()).status_code == 200

    # Return to admin and submit fake-but-well-formed ciphertext. The server only
    # validates/stores ciphertext; actual AES-GCM encryption occurs in the browser.
    client.post("/api/logout", json={})
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    payload = {
        "recipient_id": member_id,
        "ciphertext": base64.b64encode(b"X" * 64).decode(),
        "iv": base64.b64encode(b"I" * 12).decode(),
        "wraps": {
            str(admin["id"]): base64.b64encode(b"A" * 384).decode(),
            str(member["id"]): base64.b64encode(b"B" * 384).decode(),
        },
    }
    sent = client.post("/api/messages", json=payload)
    assert sent.status_code == 200
    admin_messages = client.get(f"/api/messages?with_user={member_id}").json()["messages"]
    assert len(admin_messages) == 1
    assert admin_messages[0]["wrapped_key"] == payload["wraps"][str(admin["id"])]

    client.post("/api/logout", json={})
    client.post("/api/login", json={"email": "member@test.example", "password": "another-long-password"})
    member_messages = client.get(f"/api/messages?with_user={admin['id']}").json()["messages"]
    assert len(member_messages) == 1
    assert member_messages[0]["wrapped_key"] == payload["wraps"][str(member["id"])]
    assert "wraps" not in member_messages[0]
