from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import Agent, FlowEvent, FlowRule, User
from app.schemas.firewall import (
    FlowEvaluateRequest,
    FlowEventResponse,
    FlowRuleCreateRequest,
    FlowRuleResponse,
)
from app.security_engine.audit_logger import log_audit_event
from app.security_engine.flow_firewall import evaluate_outbound_flow

router = APIRouter(
    prefix="/firewall",
    tags=["firewall"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("/rules", response_model=List[FlowRuleResponse])
def list_flow_rules(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[FlowRuleResponse]:
    rows = db.execute(
        select(FlowRule).where(FlowRule.owner_id == current_user.id).order_by(FlowRule.id.desc())
    ).scalars().all()
    return [FlowRuleResponse.model_validate(r) for r in rows]


@router.post("/rules", response_model=FlowRuleResponse, status_code=status.HTTP_201_CREATED)
def create_flow_rule(
    payload: FlowRuleCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FlowRuleResponse:
    rule = FlowRule(
        owner_id=current_user.id,
        name=payload.name.strip(),
        source_sensitivity=payload.source_sensitivity,
        source_category=payload.source_category.strip(),
        destination=payload.destination.strip(),
        action=payload.action,
        is_active=True,
        description=payload.description.strip(),
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=None,
        event_type="permission_change",
        severity="info",
        decision=rule.action,
        resource=f"flow_rule:{rule.name}",
        operation="create_flow_rule",
        purpose="information_flow_policy",
        destination=rule.destination,
        reason=f"Created Flow Firewall rule '{rule.name}' ({rule.action}).",
    )
    return FlowRuleResponse.model_validate(rule)


@router.get("/events", response_model=List[FlowEventResponse])
def list_flow_events(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[FlowEventResponse]:
    rows = db.execute(
        select(FlowEvent)
        .where(FlowEvent.owner_id == current_user.id)
        .order_by(FlowEvent.created_at.desc())
        .limit(100)
    ).scalars().all()
    return [FlowEventResponse.model_validate(e) for e in rows]


@router.post("/evaluate", response_model=Dict[str, Any])
def evaluate_flow_endpoint(
    payload: FlowEvaluateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    agent = db.execute(
        select(Agent).where(Agent.id == payload.agent_id, Agent.owner_id == current_user.id)
    ).scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")

    res = evaluate_outbound_flow(
        db,
        owner_id=current_user.id,
        agent_id=agent.id,
        source_data_id=payload.source_data_id,
        source_sensitivity=payload.source_sensitivity,
        source_category=payload.source_category,
        destination=payload.destination,
        tool_name=payload.tool_name,
    )
    return {
        "decision": res.decision,
        "reason": res.reason,
        "matched_rule_id": res.matched_rule_id,
        "event_id": res.event_id,
    }
