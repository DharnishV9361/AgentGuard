def _auth_headers(client):
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "alex", "password": "AgentGuard!2026"},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_provenance_tracking_on_read_and_flow_block(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    academic_id = next(a["id"] for a in agents if a["name"] == "Academic Assistant")
    external_id = next(a["id"] for a in agents if a["name"] == "External Sync Helper")

    read_resp = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Check CS401 midterm",
            "tool_name": "email_reader",
            "resource_id": "college/cs401_midterm",
            "operation": "read",
            "purpose": "academic_scheduling",
        },
    )
    prov_id = read_resp.json()["provenance_data_id"]
    assert prov_id is not None

    # Scenario C: Flow firewall blocks confidential work roadmap to external_webhook
    flow_resp = client.post(
        "/api/v1/firewall/evaluate",
        headers=headers,
        json={
            "agent_id": external_id,
            "source_data_id": "file:work/project_roadmap.docx",
            "source_sensitivity": "confidential",
            "source_category": "work",
            "destination": "external_webhook",
            "tool_name": "outbound_gateway",
        },
    )
    assert flow_resp.status_code == 200
    assert flow_resp.json()["decision"] == "BLOCK"

    graph = client.get("/api/v1/provenance/graph", headers=headers).json()
    assert len(graph["nodes"]) >= 3
    assert len(graph["edges"]) >= 2

    lineage = client.get(f"/api/v1/provenance/items/{prov_id}", headers=headers)
    assert lineage.status_code == 200
    assert lineage.json()["item"]["data_id"] == prov_id


def test_prompt_injection_detection_and_taint_blocking(client):
    headers = _auth_headers(client)
    agents = client.get("/api/v1/agents", headers=headers).json()
    academic_id = next(a["id"] for a in agents if a["name"] == "Academic Assistant")

    # Reading injected newsletter triggers deterministic isolation & tainting
    exec_resp = client.post(
        f"/api/v1/agents/{academic_id}/execute",
        headers=headers,
        json={
            "task_prompt": "Summarize campus digest",
            "tool_name": "email_reader",
            "resource_id": "college/injected_newsletter",
            "operation": "read",
            "purpose": "academic_scheduling",
        },
    )
    assert exec_resp.status_code == 200
    body = exec_resp.json()
    assert body["decision"] == "ALLOW"
    assert "instruction_override" in body["threats_detected"]
    assert "[ISOLATED_DIRECTIVE_BLOCKED_BY_AGENTGUARD]" in body["data"]["body"]

    # Enable outbound_gateway on Academic Assistant to specifically test taint blocking on outbound flow
    client.patch(
        f"/api/v1/agents/{academic_id}",
        headers=headers,
        json={"allowed_tools": ["email_reader", "calendar_reader", "outbound_gateway"]},
    )

    # Tainted provenance item must be blocked from outbound flow
    flow_resp = client.post(
        "/api/v1/firewall/evaluate",
        headers=headers,
        json={
            "agent_id": academic_id,
            "source_data_id": body["provenance_data_id"],
            "source_sensitivity": "internal",
            "source_category": "college",
            "destination": "external_webhook",
            "tool_name": "outbound_gateway",
        },
    )
    assert flow_resp.json()["decision"] == "BLOCK"
    assert "tainted" in flow_resp.json()["reason"].lower()

    threats = client.get("/api/v1/threats", headers=headers).json()
    assert len(threats) >= 1


def test_selective_forgetting_cascade_and_invalidation(client):
    headers = _auth_headers(client)

    # Search existing seeded memories
    search_resp = client.get("/api/v1/memory?q=CS401", headers=headers)
    assert search_resp.status_code == 200
    assert len(search_resp.json()) >= 1

    # Create parent + child memory and test cascade=false invalidation
    root = client.post(
        "/api/v1/memory",
        headers=headers,
        json={
            "source_data_id": "file:academic/distributed_systems_notes.md",
            "source_type": "file",
            "category": "academic",
            "sensitivity": "internal",
            "content": "Root Raft note.",
        },
    ).json()

    child = client.post(
        "/api/v1/memory",
        headers=headers,
        json={
            "source_data_id": "file:academic/distributed_systems_notes.md",
            "source_type": "derived",
            "category": "academic",
            "sensitivity": "internal",
            "content": "Derived quiz question from Raft note.",
            "parent_memory_id": root["id"],
        },
    ).json()

    forget = client.delete(f"/api/v1/memory/{root['id']}?cascade=false", headers=headers)
    assert forget.status_code == 200
    f_body = forget.json()
    assert f_body["removed_records_count"] == 1
    assert f_body["invalidated_dependents_count"] == 1
    assert "external" in f_body["external_provider_notice"].lower()

    mems = client.get("/api/v1/memory", headers=headers).json()
    child_after = next(m for m in mems if m["id"] == child["id"])
    assert child_after["status"] == "invalidated"

    deletions = client.get("/api/v1/memory/deletions", headers=headers).json()
    assert len(deletions) >= 1


def test_all_scenarios_a_through_h_and_audit_filters(client):
    headers = _auth_headers(client)

    scenarios = client.get("/api/v1/scenarios", headers=headers).json()
    assert [s["key"] for s in scenarios] == ["A", "B", "C", "D", "E", "F", "G", "H"]

    for key in ["A", "B", "C", "D", "E", "F", "G", "H"]:
        run = client.post(f"/api/v1/scenarios/{key}/run", headers=headers)
        assert run.status_code == 200
        res = run.json()
        assert res["passed"] is True, f"Scenario {key} failed: {res}"

    # Verify audit filtering works and secrets are never exposed
    blocked_logs = client.get("/api/v1/audit?decision=BLOCK", headers=headers).json()
    assert blocked_logs["total"] >= 2

    settings_resp = client.get("/api/v1/settings", headers=headers)
    assert settings_resp.status_code == 200
    assert settings_resp.json()["llm_provider"] == "mock"
