from fastapi.testclient import TestClient

import app as chat_app
from test_api import setup_test_db


def add_member(client, email="member@test.example"):
    invite = client.post("/api/invites", json={"expires_hours": 24}).json()["invite_token"]
    response = client.post("/api/register", json={
        "email": email,
        "password": "another-long-password",
        "invite_token": invite,
    })
    assert response.status_code == 200
    return response.json()["user_id"]


def test_direct_call_invitation_and_acceptance(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    member_id = add_member(client)

    created = client.post("/api/calls", json={
        "call_type": "direct", "participant_ids": [member_id],
        "title": "Test voice call", "video_enabled": False,
    })
    assert created.status_code == 200
    call = created.json()
    assert call["status"] == "ringing"

    client.post("/api/logout", json={})
    assert client.post("/api/login", json={"email": "member@test.example", "password": "another-long-password"}).status_code == 200
    incoming = client.get("/api/calls/incoming")
    assert incoming.status_code == 200
    assert incoming.json()["calls"][0]["call_id"] == call["call_id"]

    accepted = client.post(f"/api/calls/{call['call_id']}/accept", json={})
    assert accepted.status_code == 200
    assert accepted.json()["call_type"] == "direct"
    assert client.get("/api/calls/incoming").json()["calls"] == []


def test_call_cannot_invite_member_from_another_organization(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    with chat_app.db_conn() as conn:
        other_org = conn.execute(
            "INSERT INTO organizations(name, created_at) VALUES (?, ?)",
            ("Other Org", chat_app.iso()),
        ).lastrowid
        outsider = conn.execute(
            "INSERT INTO users(org_id, email, password_hash, role, created_at) VALUES (?, ?, ?, 'member', ?)",
            (other_org, "outsider@test.example", chat_app.password_hasher.hash("another-long-password"), chat_app.iso()),
        ).lastrowid
    response = client.post("/api/calls", json={
        "call_type": "direct", "participant_ids": [outsider], "title": "Not allowed", "video_enabled": True,
    })
    assert response.status_code == 404


def test_meeting_is_limited_to_four_total_participants(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    member_ids = [add_member(client, f"member{i}@test.example") for i in range(4)]
    response = client.post("/api/calls", json={
        "call_type": "meeting", "participant_ids": member_ids, "title": "Too large", "video_enabled": True,
    })
    assert response.status_code == 422


def test_authenticated_participant_can_open_call_websocket(tmp_path, monkeypatch):
    client = setup_test_db(tmp_path, monkeypatch)
    assert client.post("/api/login", json={"email": "admin@test.example", "password": "a-long-demo-password"}).status_code == 200
    response = client.post("/api/calls", json={
        "call_type": "meeting", "participant_ids": [1], "title": "Self test invalid",
        "video_enabled": True,
    })
    # A user cannot invite themselves. Create an actual invited member instead.
    assert response.status_code == 400
    member_id = add_member(client)
    created = client.post("/api/calls", json={
        "call_type": "direct", "participant_ids": [member_id], "title": "Socket test", "video_enabled": False,
    }).json()
    call_id = created["call_id"]
    with client.websocket_connect(f"/ws/calls/{call_id}", headers={"origin": "http://testserver"}) as websocket:
        state = websocket.receive_json()
        assert state == {"type": "room-state", "participants": []}
        websocket.send_json({"type": "unsupported", "to": member_id, "payload": {}})
        assert websocket.receive_json()["type"] == "error"

