from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.orchestrator import run_agent_workflow
from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import Agent, AuditLog, PermissionRule, User
from app.schemas.agent import (
    AgentCreateRequest,
    AgentExecuteRequest,
    AgentExecuteResponse,
    AgentResponse,
    AgentUpdateRequest,
)
from app.schemas.audit import AuditLogResponse
from app.schemas.permission import PermissionRuleResponse
from app.security_engine.audit_logger import log_audit_event
from app.tools import SUPPORTED_TOOL_NAMES, list_all_mock_resources

router = APIRouter(
    prefix="/agents",
    tags=["agents"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


def _validate_tools(tools: List[str]) -> List[str]:
    invalid = [t for t in tools if t not in SUPPORTED_TOOL_NAMES]
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported tools requested: {', '.join(invalid)}",
        )
    return list(dict.fromkeys(tools))


def _get_owned_agent(db: Session, agent_id: int, user_id: int) -> Agent:
    agent = db.execute(
        select(Agent).where(Agent.id == agent_id, Agent.owner_id == user_id)
    ).scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return agent


@router.get("", response_model=List[AgentResponse])
def list_agents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[AgentResponse]:
    rows = db.execute(
        select(Agent).where(Agent.owner_id == current_user.id).order_by(Agent.id.asc())
    ).scalars().all()
    return [AgentResponse.model_validate(a) for a in rows]


@router.get("/resources", response_model=List[Dict[str, str]])
def list_mock_resources(
    current_user: User = Depends(get_current_user),
) -> List[Dict[str, str]]:
    _ = current_user
    return list_all_mock_resources()


@router.post("", response_model=AgentResponse, status_code=status.HTTP_201_CREATED)
def create_agent(
    payload: AgentCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AgentResponse:
    clean_tools = _validate_tools(payload.allowed_tools)
    agent = Agent(
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        role=payload.role.strip(),
        status="active",
        trust_level=payload.trust_level,
        allowed_tools=clean_tools,
        llm_provider="mock",
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=agent.id,
        event_type="permission_change",
        severity="info",
        decision="ALLOW",
        resource=f"agent:{agent.id}",
        operation="create_agent",
        purpose="agent_registration",
        reason=f"Registered AI agent '{agent.name}' with tools {clean_tools}.",
        metadata={"trust_level": agent.trust_level, "allowed_tools": clean_tools},
    )
    return AgentResponse.model_validate(agent)


@router.get("/{agent_id}", response_model=Dict[str, Any])
def get_agent_detail(
    agent_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    agent = _get_owned_agent(db, agent_id, current_user.id)
    perms = db.execute(
        select(PermissionRule)
        .where(PermissionRule.agent_id == agent.id, PermissionRule.owner_id == current_user.id)
        .order_by(PermissionRule.id.desc())
    ).scalars().all()
    activity = db.execute(
        select(AuditLog)
        .where(AuditLog.agent_id == agent.id, AuditLog.owner_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(20)
    ).scalars().all()

    return {
        "agent": AgentResponse.model_validate(agent),
        "permissions": [PermissionRuleResponse.model_validate(p) for p in perms],
        "recent_activity": [AuditLogResponse.model_validate(a) for a in activity],
    }


@router.patch("/{agent_id}", response_model=AgentResponse)
def update_agent(
    agent_id: int,
    payload: AgentUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AgentResponse:
    agent = _get_owned_agent(db, agent_id, current_user.id)
    if agent.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revoked agents are permanently locked and cannot be modified or reactivated.",
        )
    if payload.status == "revoked":
        return revoke_agent(agent_id=agent_id, current_user=current_user, db=db)

    if payload.description is not None:
        agent.description = payload.description.strip()
    if payload.status is not None:
        agent.status = payload.status
    if payload.trust_level is not None:
        agent.trust_level = payload.trust_level
    if payload.allowed_tools is not None:
        agent.allowed_tools = _validate_tools(payload.allowed_tools)

    db.commit()
    db.refresh(agent)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=agent.id,
        event_type="permission_change",
        severity="info",
        decision="ALLOW",
        resource=f"agent:{agent.id}",
        operation="update_agent",
        purpose="agent_configuration",
        reason=f"Updated agent '{agent.name}' (status={agent.status}, tools={agent.allowed_tools}).",
    )
    return AgentResponse.model_validate(agent)


@router.post("/{agent_id}/revoke", response_model=AgentResponse)
def revoke_agent(
    agent_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AgentResponse:
    agent = _get_owned_agent(db, agent_id, current_user.id)
    now = datetime.now(timezone.utc)
    agent.status = "revoked"

    active_rules = db.execute(
        select(PermissionRule).where(
            PermissionRule.agent_id == agent.id,
            PermissionRule.owner_id == current_user.id,
            PermissionRule.is_active.is_(True),
        )
    ).scalars().all()

    revoked_count = 0
    for rule in active_rules:
        rule.is_active = False
        rule.revoked_at = now
        revoked_count += 1

    db.commit()
    db.refresh(agent)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=agent.id,
        event_type="permission_change",
        severity="warning",
        decision="DENY",
        resource=f"agent:{agent.id}",
        operation="revoke_agent",
        purpose="security_revocation",
        reason=f"Revoked agent '{agent.name}' and deactivated {revoked_count} permission rules.",
        metadata={"revoked_rules": revoked_count},
    )
    return AgentResponse.model_validate(agent)


@router.post("/{agent_id}/execute", response_model=AgentExecuteResponse)
def execute_agent_task(
    agent_id: int,
    payload: AgentExecuteRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AgentExecuteResponse:
    agent = _get_owned_agent(db, agent_id, current_user.id)

    state = run_agent_workflow(
        db,
        user_id=current_user.id,
        agent_id=agent.id,
        task_prompt=payload.task_prompt,
        tool_name=payload.tool_name,
        resource_id=payload.resource_id,
        operation=payload.operation,
        purpose=payload.purpose,
        destination=payload.destination,
        llm_provider_name=agent.llm_provider,
    )

    return AgentExecuteResponse(
        decision=state.get("decision", "DENY"),
        reason=state.get("reason", "Denied by default policy."),
        agent_id=agent.id,
        tool_name=payload.tool_name,
        resource_id=payload.resource_id,
        data=state.get("filtered_data"),
        threats_detected=state.get("threats_detected", []),
        provenance_data_id=state.get("provenance_data_id"),
        approval_request_id=state.get("approval_request_id"),
        agent_summary=state.get("agent_summary"),
    )
