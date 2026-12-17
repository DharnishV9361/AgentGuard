def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app_name"] == "AgentGuard"
    assert body["database"] == "connected"


def test_protected_endpoint_requires_auth(client):
    response = client.get("/api/v1/dashboard/summary")
    assert response.status_code == 401


def test_login_and_dashboard_summary(client):
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "alex", "password": "AgentGuard!2026"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    assert login_resp.json()["user"]["username"] == "alex"

    summary_resp = client.get(
        "/api/v1/dashboard/summary",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["total_agents"] == 3
    assert summary["active_agents"] == 3
    assert summary["active_permissions"] == 3
    assert "recent_activity" in summary


def test_register_and_reject_duplicate(client):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "sam_sec",
            "email": "sam@example.com",
            "password": "StrongPassword!99",
        },
    )
    assert reg.status_code == 201
    assert reg.json()["username"] == "sam_sec"

    dup = client.post(
        "/api/v1/auth/register",
        json={
            "username": "sam_sec",
            "email": "sam@example.com",
            "password": "StrongPassword!99",
        },
    )
    assert dup.status_code == 409
