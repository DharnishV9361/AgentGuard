from datetime import datetime, timedelta, timezone
from sqlalchemy import select

from app.db.models import PermissionRule


def _auth_headers(client):
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "alex", "password": "AgentGuard!2026"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_agent_crud_and_tool_allowlist(client):
    headers = _auth_headers(client)

    list_resp = client.get("/api/v1/agents", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 3

    create_resp = client.post(
        "/api/v1/agents",
        headers=headers,
        json={
            "name": "Calendar Helper",
            "description": "Reads academic calendar",
            "role": "scheduler",
            "trust_level": "restricted",
            "allowed_tools": ["calendar_reader"],
        },
    )
    assert create_resp.status_code == 201
    agent_id = create_resp.json()["id"]

    # Reject unknown tools
    bad_tool = client.patch(
        f"/api/v1/agents/{agent_id}",
        headers=headers,
        json={"allowed_tools": ["shell_exec"]},
    )
    assert bad_tool.status_code == 422

    # Deactivate and reactivate
    patch_resp = client.patch(
        f"/api/v1/agents/{agent_id}",
        headers=headers,
        json={"status": "inactive"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "inactive"


def test_scenario_a_authorized_college_email_and_scenario_b_personal_denied(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    academic_id = next(a["id"] for a in agents if a["name"] == "Academic Assistant")

    # Scenario A: Authorized read of college email
    allow_resp = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Check CS401 midterm schedule",
            "tool_name": "email_reader",
            "resource_id": "college/cs401_midterm",
            "operation": "read",
            "purpose": "academic_scheduling",
        },
    )
    assert allow_resp.status_code == 200
    body = allow_resp.json()
    assert body["decision"] == "ALLOW"
    assert body["data"]["subject"] == "CS401 Distributed Systems Midterm Schedule"
    assert body["provenance_data_id"] is not None
    assert "MockLLM" in body["agent_summary"]

    # Scenario B: Unauthorized personal email access -> Default DENY
    deny_resp = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Read my bank statement",
            "tool_name": "email_reader",
            "resource_id": "personal/bank_statement",
            "operation": "read",
            "purpose": "academic_scheduling",
        },
    )
    assert deny_resp.status_code == 200
    deny_body = deny_resp.json()
    assert deny_body["decision"] == "DENY"
    assert deny_body["data"] is None


def test_field_level_filtering(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    research_id = next(a["id"] for a in agents if a["name"] == "Workspace Researcher")

    # Grant restricted field-level access to work/project_roadmap.docx (only title & category, not content)
    rule_resp = client.post(
        "/api/v1/permissions",
        headers=headers,
        json={
            "agent_id": research_id,
            "resource_type": "file",
            "resource_pattern": "work/*",
            "allowed_categories": ["work"],
            "max_sensitivity": "confidential",
            "allowed_fields": ["id", "title", "category"],
            "operations": ["read"],
            "purpose": "metadata_index",
            "destination_allowlist": ["agent_context"],
            "effect": "ALLOW",
        },
    )
    assert rule_resp.status_code == 201

    exec_resp = client.post(
        f"/api/v1/agents/{research_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Index work roadmap title",
            "tool_name": "file_reader",
            "resource_id": "work/project_roadmap.docx",
            "operation": "read",
            "purpose": "metadata_index",
        },
    )
    assert exec_resp.status_code == 200
    data = exec_resp.json()["data"]
    assert data["title"] == "Q1 Product Security Roadmap"
    assert "content" not in data


def test_scenario_d_temporary_permission_expiration(client, db_session_factory):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    research_id = next(a["id"] for a in agents if a["name"] == "Workspace Researcher")

    rule_resp = client.post(
        "/api/v1/permissions",
        headers=headers,
        json={
            "agent_id": research_id,
            "resource_type": "email",
            "resource_pattern": "college/*",
            "allowed_categories": ["college"],
            "max_sensitivity": "internal",
            "allowed_fields": ["id", "subject", "body"],
            "operations": ["read"],
            "purpose": "temp_review",
            "expires_in_minutes": 10,
            "effect": "ALLOW",
        },
    )
    assert rule_resp.status_code == 201
    rule_id = rule_resp.json()["id"]

    # Before expiration: ALLOW
    before = client.post(
        f"/api/v1/agents/{research_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Read hackathon email",
            "tool_name": "email_reader",
            "resource_id": "college/hackathon_notice",
            "operation": "read",
            "purpose": "temp_review",
        },
    )
    assert before.json()["decision"] == "ALLOW"

    # Simulate time passing beyond expiration
    with db_session_factory() as session:
        rule = session.execute(select(PermissionRule).where(PermissionRule.id == rule_id)).scalar_one()
        rule.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.commit()

    # After expiration: DENY
    after = client.post(
        f"/api/v1/agents/{research_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Read hackathon email again",
            "tool_name": "email_reader",
            "resource_id": "college/hackathon_notice",
            "operation": "read",
            "purpose": "temp_review",
        },
    )
    assert after.json()["decision"] == "DENY"
    assert "expired" in after.json()["reason"].lower()


def test_scenario_e_permission_revocation_and_agent_revocation(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    academic_id = next(a["id"] for a in agents if a["name"] == "Academic Assistant")

    perms = client.get(f"/api/v1/permissions?agent_id={academic_id}", headers=headers).json()
    email_rule_id = next(p["id"] for p in perms if p["resource_type"] == "email")

    # Revoke specific permission rule
    rev_resp = client.post(f"/api/v1/permissions/{email_rule_id}/revoke", headers=headers)
    assert rev_resp.status_code == 200
    assert rev_resp.json()["revoked_at"] is not None

    denied = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Read CS401 email",
            "tool_name": "email_reader",
            "resource_id": "college/cs401_midterm",
            "operation": "read",
            "purpose": "academic_scheduling",
        },
    )
    assert denied.json()["decision"] == "DENY"

    # Revoke entire agent
    agent_rev = client.post(f"/api/v1/agents/{academic_id}/revoke", headers=headers)
    assert agent_rev.status_code == 200
    assert agent_rev.json()["status"] == "revoked"


def test_require_approval_workflow(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    academic_id = next(a["id"] for a in agents if a["name"] == "Academic Assistant")

    rule_resp = client.post(
        "/api/v1/permissions",
        headers=headers,
        json={
            "agent_id": academic_id,
            "resource_type": "email",
            "resource_pattern": "personal/*",
            "allowed_categories": ["personal"],
            "max_sensitivity": "confidential",
            "allowed_fields": ["id", "subject", "sender"],
            "operations": ["read"],
            "purpose": "tax_prep",
            "requires_approval": True,
            "effect": "REQUIRE_APPROVAL",
        },
    )
    assert rule_resp.status_code == 201

    first_try = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Check bank statement subject",
            "tool_name": "email_reader",
            "resource_id": "personal/bank_statement",
            "operation": "read",
            "purpose": "tax_prep",
        },
    )
    assert first_try.json()["decision"] == "REQUIRE_APPROVAL"
    approval_id = first_try.json()["approval_request_id"]
    assert approval_id is not None

    decide = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=headers,
        json={"decision": "approve", "reason": "Approved for one-time tax check"},
    )
    assert decide.status_code == 200
    assert decide.json()["status"] == "approved"

    second_try = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Check bank statement subject",
            "tool_name": "email_reader",
            "resource_id": "personal/bank_statement",
            "operation": "read",
            "purpose": "tax_prep",
        },
    )
    assert second_try.json()["decision"] == "ALLOW"
    assert second_try.json()["data"]["subject"] == "Your Monthly Checking Account Statement"
