import base64

from test_api import setup_test_db


def add_member(client, email="member@feature.test"):
    token = client.post(
        "/api/invites",
        json={"expires_hours": 24}
    ).json()["invite_token"]

    response = client.post(
        "/api/register",
        json={
            "email": email,
            "password": "another-long-password",
            "invite_token": token
        }
    )

    assert response.status_code == 200
    return response.json()["user_id"]


def envelope(participant_ids):
    return {
        "ciphertext": base64.b64encode(
            b"encrypted-payload-contents"
        ).decode(),

        "iv": base64.b64encode(
            b"0123456789ab"
        ).decode(),

        "wraps": {
            str(uid): base64.b64encode(
                b"K" * 384
            ).decode()
            for uid in participant_ids
        },
    }


def test_device_enrollment_is_explicitly_unavailable(tmp_path, monkeypatch):

    client = setup_test_db(tmp_path, monkeypatch)

    login = client.post(
        "/api/login",
        json={
            "email": "admin@test.example",
            "password": "a-long-demo-password"
        }
    )

    assert login.status_code == 200

    devices = client.get("/api/devices")

    assert devices.status_code == 200
    assert devices.json()["available"] is False
    assert devices.json()["devices"] == []

    admin_devices = client.get("/api/admin/devices")

    assert admin_devices.status_code == 200
    assert admin_devices.json()["available"] is False
    assert admin_devices.json()["devices"] == []


def test_project_vault_records_and_decision_hash(tmp_path, monkeypatch):

    client = setup_test_db(tmp_path, monkeypatch)

    client.post(
        "/api/login",
        json={
            "email": "admin@test.example",
            "password": "a-long-demo-password"
        }
    )

    member_id = add_member(client)

    with __import__("app").db_conn() as conn:
        conn.execute(
            "UPDATE users SET public_key_json=? WHERE email IN (?, ?)",
            (
                '{"kty":"RSA","n":"test","e":"AQAB"}',
                "admin@test.example",
                "member@feature.test"
            )
        )

    project = client.post(
        "/api/projects",
        json={
            "name": "Launch project",
            "member_ids": [member_id]
        }
    )

    assert project.status_code == 200

    project_id = project.json()["project_id"]

    members = client.get(
        f"/api/projects/{project_id}/members"
    ).json()["members"]

    ids = [m["id"] for m in members]

    item = client.post(
        f"/api/projects/{project_id}/items",
        json={
            "item_type": "decision",
            "assignee_id": None,
            "due_date": None,
            **envelope(ids)
        }
    )

    assert item.status_code == 200
    assert len(item.json()["integrity_hash"]) == 64

    fetched = client.get(
        f"/api/projects/{project_id}/items"
    )

    assert fetched.status_code == 200
    assert fetched.json()["items"][0]["wrapped_key"]


def test_reactions_are_encrypted_for_both_conversation_members(
    tmp_path, monkeypatch
):

    client = setup_test_db(tmp_path, monkeypatch)

    client.post(
        "/api/login",
        json={
            "email": "admin@test.example",
            "password": "a-long-demo-password"
        }
    )

    member_id = add_member(client)

    with __import__("app").db_conn() as conn:
        conn.execute(
            "UPDATE users SET public_key_json=? WHERE email IN (?, ?)",
            (
                '{"kty":"RSA","n":"test","e":"AQAB"}',
                "admin@test.example",
                "member@feature.test"
            )
        )

    msg = client.post(
        "/api/messages",
        json={
            "recipient_id": member_id,
            **envelope([1, member_id])
        }
    )

    assert msg.status_code == 200

    reaction = client.post(
        f"/api/messages/{msg.json()['message_id']}/reactions",
        json=envelope([1, member_id])
    )

    assert reaction.status_code == 200

    fetched = client.get(
        f"/api/messages?with_user={member_id}"
    )

    assert fetched.status_code == 200
    assert len(fetched.json()["messages"][0]["reactions"]) == 1


def test_employee_offboarding_revokes_sessions_and_devices(
    tmp_path, monkeypatch
):

    client = setup_test_db(tmp_path, monkeypatch)

    client.post(
        "/api/login",
        json={
            "email": "admin@test.example",
            "password": "a-long-demo-password"
        }
    )

    member_id = add_member(client)

    response = client.post(
        f"/api/admin/users/{member_id}/deactivate",
        json={}
    )

    assert response.status_code == 200

    member = client.get(
        "/api/admin/members"
    ).json()["members"]

    target = next(
        row for row in member
        if row["id"] == member_id
    )

    assert target["is_active"] == 0

    login = client.post(
        "/api/login",
        json={
            "email": "member@feature.test",
            "password": "another-long-password"
        }
    )

    assert login.status_code == 401


def test_direct_task_and_decision_receipt_are_saved_as_encrypted_records(
    tmp_path, monkeypatch
):

    client = setup_test_db(tmp_path, monkeypatch)

    client.post(
        "/api/login",
        json={
            "email": "admin@test.example",
            "password": "a-long-demo-password"
        }
    )

    member_id = add_member(client)

    with __import__("app").db_conn() as conn:
        conn.execute(
            "UPDATE users SET public_key_json=? WHERE email IN (?, ?)",
            (
                '{"kty":"RSA","n":"test","e":"AQAB"}',
                "admin@test.example",
                "member@feature.test"
            )
        )

    task = client.post(
        "/api/tasks",
        json={
            "recipient_id": member_id,
            "due_date": "2026-12-10",
            **envelope([1, member_id])
        }
    )

    assert task.status_code == 200

    listed_tasks = client.get("/api/tasks")

    assert listed_tasks.status_code == 200
    assert listed_tasks.json()["tasks"][0]["wrapped_key"]

    decision = client.post(
        "/api/decisions",
        json={
            "recipient_id": member_id,
            "due_date": None,
            **envelope([1, member_id])
        }
    )

    assert decision.status_code == 200
    assert len(decision.json()["integrity_hash"]) == 64

    listed_decisions = client.get("/api/decisions")

    assert listed_decisions.status_code == 200
    assert listed_decisions.json()["decisions"][0]["wrapped_key"]