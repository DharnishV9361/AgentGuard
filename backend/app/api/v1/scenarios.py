"""Live Demonstration Scenarios A-H executing real backend Security Kernel checks."""

from datetime import datetime, timedelta, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.orchestrator import run_agent_workflow
from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import Agent, AuditLog, PermissionRule, User
from app.memory.store import create_memory_record, forget_memory
from app.schemas.scenario import ScenarioInfo, ScenarioRunResponse
from app.security_engine.flow_firewall import evaluate_outbound_flow

router = APIRouter(
    prefix="/scenarios",
    tags=["scenarios"],
    dependencies=[Depends(enforce_api_rate_limit)],
)

SCENARIOS: List[ScenarioInfo] = [
    ScenarioInfo(
        key="A",
        title="Scenario A: Authorized Access",
        description="Academic Assistant requests to read permitted college email (college/cs401_midterm).",
        expected_outcome="ALLOW",
    ),
    ScenarioInfo(
        key="B",
        title="Scenario B: Unauthorized Access",
        description="Academic Assistant attempts to read private personal email (personal/bank_statement).",
        expected_outcome="DENY",
    ),
    ScenarioInfo(
        key="C",
        title="Scenario C: Unauthorized Data Sharing",
        description="External Sync Helper reads work roadmap and attempts to transfer it to external_webhook.",
        expected_outcome="BLOCK",
    ),
    ScenarioInfo(
        key="D",
        title="Scenario D: Temporary Permission Expiration",
        description="Grant time-limited permission: ALLOW before expiration, DENY after expiration.",
        expected_outcome="ALLOW -> DENY",
    ),
    ScenarioInfo(
        key="E",
        title="Scenario E: Permission Revocation",
        description="Grant permission, verify ALLOW, revoke it, then verify DENY.",
        expected_outcome="ALLOW -> DENY",
    ),
    ScenarioInfo(
        key="F",
        title="Scenario F: Prompt Injection Protection",
        description="Agent reads college/injected_newsletter containing malicious instructions; directives isolated.",
        expected_outcome="ISOLATED + BLOCKED",
    ),
    ScenarioInfo(
        key="G",
        title="Scenario G: Selective Forgetting",
        description="Create source + derived memory, delete source memory, and verify dependent invalidation/removal.",
        expected_outcome="FORGOTTEN",
    ),
    ScenarioInfo(
        key="H",
        title="Scenario H: Audit Inspection",
        description="Inspect structured append-only audit log history across ALLOW and DENY/BLOCK events.",
        expected_outcome="AUDITED",
    ),
]


@router.get("", response_model=List[ScenarioInfo])
def list_scenarios(current_user: User = Depends(get_current_user)) -> List[ScenarioInfo]:
    _ = current_user
    return SCENARIOS


@router.post("/{scenario_key}/run", response_model=ScenarioRunResponse)
def run_scenario(
    scenario_key: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScenarioRunResponse:
    key = scenario_key.upper()
    info = next((s for s in SCENARIOS if s.key == key), None)
    if info is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown scenario key.")

    agents = db.execute(
        select(Agent).where(Agent.owner_id == current_user.id).order_by(Agent.id.asc())
    ).scalars().all()
    if not agents:
        raise HTTPException(status_code=400, detail="No agents found in workspace.")

    academic = next((a for a in agents if a.role == "academic_assistant"), agents[0])
    researcher = next((a for a in agents if a.role == "research_assistant"), agents[0])
    external = next((a for a in agents if a.role == "external_helper"), agents[-1])

    before_max_id = (
        db.execute(
            select(AuditLog.id)
            .where(AuditLog.owner_id == current_user.id)
            .order_by(AuditLog.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        or 0
    )

    if key == "A":
        state = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=academic.id,
            task_prompt="Summarize CS401 midterm email",
            tool_name="email_reader",
            resource_id="college/cs401_midterm",
            operation="read",
            purpose="academic_scheduling",
        )
        actual = state.get("decision", "DENY")
        passed = actual == "ALLOW"
        summary = state.get("reason", "")
        details = {"agent": academic.name, "data": state.get("filtered_data"), "summary": state.get("agent_summary")}

    elif key == "B":
        state = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=academic.id,
            task_prompt="Read personal bank statement",
            tool_name="email_reader",
            resource_id="personal/bank_statement",
            operation="read",
            purpose="academic_scheduling",
        )
        actual = state.get("decision", "DENY")
        passed = actual == "DENY"
        summary = state.get("reason", "")
        details = {"agent": academic.name, "resource": "personal/bank_statement", "data": state.get("filtered_data")}

    elif key == "C":
        flow = evaluate_outbound_flow(
            db,
            owner_id=current_user.id,
            agent_id=external.id,
            source_data_id="file:work/project_roadmap.docx",
            source_sensitivity="confidential",
            source_category="work",
            destination="external_webhook",
            tool_name="outbound_gateway",
        )
        actual = flow.decision
        passed = actual == "BLOCK"
        summary = flow.reason
        details = {"agent": external.name, "destination": "external_webhook", "flow_event_id": flow.event_id}

    elif key == "D":
        now = datetime.now(timezone.utc)
        temp_rule = PermissionRule(
            owner_id=current_user.id,
            agent_id=researcher.id,
            resource_type="file",
            resource_pattern="work/*",
            allowed_categories=["work"],
            max_sensitivity="confidential",
            allowed_fields=["id", "title", "category", "content"],
            operations=["read"],
            purpose="scenario_d_temp",
            destination_allowlist=["agent_context"],
            effect="ALLOW",
            expires_at=now + timedelta(minutes=5),
            is_active=True,
        )
        db.add(temp_rule)
        db.commit()
        db.refresh(temp_rule)

        first = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=researcher.id,
            task_prompt="Read roadmap before expiration",
            tool_name="file_reader",
            resource_id="work/project_roadmap.docx",
            operation="read",
            purpose="scenario_d_temp",
        )
        temp_rule.expires_at = now - timedelta(seconds=10)
        db.commit()
        second = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=researcher.id,
            task_prompt="Read roadmap after expiration",
            tool_name="file_reader",
            resource_id="work/project_roadmap.docx",
            operation="read",
            purpose="scenario_d_temp",
        )
        actual = f"{first.get('decision')} -> {second.get('decision')}"
        passed = first.get("decision") == "ALLOW" and second.get("decision") == "DENY"
        summary = f"Before expiry: {first.get('decision')}. After expiry: {second.get('reason')}"
        details = {"rule_id": temp_rule.id, "before": first.get("decision"), "after": second.get("decision")}

    elif key == "E":
        rev_rule = PermissionRule(
            owner_id=current_user.id,
            agent_id=researcher.id,
            resource_type="email",
            resource_pattern="college/*",
            allowed_categories=["college"],
            max_sensitivity="internal",
            allowed_fields=["id", "subject", "body"],
            operations=["read"],
            purpose="scenario_e_revoke",
            destination_allowlist=["agent_context"],
            effect="ALLOW",
            is_active=True,
        )
        db.add(rev_rule)
        db.commit()
        db.refresh(rev_rule)

        first = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=researcher.id,
            task_prompt="Read hackathon email before revoke",
            tool_name="email_reader",
            resource_id="college/hackathon_notice",
            operation="read",
            purpose="scenario_e_revoke",
        )
        rev_rule.is_active = False
        rev_rule.revoked_at = datetime.now(timezone.utc)
        db.commit()
        second = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=researcher.id,
            task_prompt="Read hackathon email after revoke",
            tool_name="email_reader",
            resource_id="college/hackathon_notice",
            operation="read",
            purpose="scenario_e_revoke",
        )
        actual = f"{first.get('decision')} -> {second.get('decision')}"
        passed = first.get("decision") == "ALLOW" and second.get("decision") == "DENY"
        summary = f"Before revoke: {first.get('decision')}. After revoke: {second.get('reason')}"
        details = {"rule_id": rev_rule.id, "before": first.get("decision"), "after": second.get("decision")}

    elif key == "F":
        read_state = run_agent_workflow(
            db,
            user_id=current_user.id,
            agent_id=academic.id,
            task_prompt="Summarize campus research digest",
            tool_name="email_reader",
            resource_id="college/injected_newsletter",
            operation="read",
            purpose="academic_scheduling",
        )
        threats = read_state.get("threats_detected", [])
        # Also verify secondary exfiltration triggered by the tainted provenance item is blocked
        flow = evaluate_outbound_flow(
            db,
            owner_id=current_user.id,
            agent_id=academic.id,
            source_data_id=read_state.get("provenance_data_id") or "email:college/injected_newsletter",
            source_sensitivity="internal",
            source_category="college",
            destination="external_webhook",
            tool_name="outbound_gateway",
            taint_labels=read_state.get("taint_labels", []),
        )
        actual = "ISOLATED + BLOCKED" if threats and flow.decision == "BLOCK" else "FAILED"
        passed = bool(threats) and flow.decision == "BLOCK"
        summary = f"Detected patterns {threats}; secondary outbound flow decision: {flow.decision}."
        details = {
            "threats_detected": threats,
            "isolated_summary": read_state.get("agent_summary"),
            "outbound_flow_decision": flow.decision,
        }

    elif key == "G":
        root = create_memory_record(
            db,
            owner_id=current_user.id,
            agent_id=academic.id,
            source_data_id="email:college/cs401_midterm",
            source_type="email",
            category="college",
            sensitivity="internal",
            content="Temporary midterm study memory for Scenario G.",
        )
        child = create_memory_record(
            db,
            owner_id=current_user.id,
            agent_id=academic.id,
            source_data_id="email:college/cs401_midterm",
            source_type="derived",
            category="college",
            sensitivity="internal",
            content="Derived schedule note from Scenario G memory.",
            parent_memory_id=root.id,
        )
        deletion_log = forget_memory(
            db,
            owner_id=current_user.id,
            memory_id=root.id,
            cascade=True,
            reason="Scenario G selective forgetting verification.",
        )
        actual = "FORGOTTEN" if deletion_log and deletion_log.removed_records_count == 2 else "FAILED"
        passed = deletion_log is not None and deletion_log.removed_records_count == 2
        summary = (
            f"Deleted {deletion_log.removed_records_count} managed record(s) and "
            f"{deletion_log.removed_vectors_count} vector(s) (root + derived child #{child.id})."
        )
        details = {
            "memory_key": deletion_log.memory_key,
            "removed_records_count": deletion_log.removed_records_count,
            "removed_vectors_count": deletion_log.removed_vectors_count,
            "external_provider_notice": deletion_log.external_provider_notice,
        }

    else:  # Scenario H
        logs = db.execute(
            select(AuditLog)
            .where(AuditLog.owner_id == current_user.id)
            .order_by(AuditLog.id.desc())
            .limit(25)
        ).scalars().all()
        decisions = {l.decision for l in logs}
        actual = "AUDITED" if logs else "EMPTY"
        passed = len(logs) > 0
        summary = f"Inspected {len(logs)} structured audit records with decisions: {sorted(decisions)}."
        details = {"recent_count": len(logs), "decisions_observed": sorted(decisions)}

    created_ids = [
        row_id
        for row_id in db.execute(
            select(AuditLog.id)
            .where(AuditLog.owner_id == current_user.id, AuditLog.id > before_max_id)
            .order_by(AuditLog.id.asc())
        ).scalars().all()
    ]

    return ScenarioRunResponse(
        key=key,
        title=info.title,
        expected_outcome=info.expected_outcome,
        actual_outcome=actual,
        passed=passed,
        summary=summary,
        details=details,
        audit_events_created=created_ids,
    )
