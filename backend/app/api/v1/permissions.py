from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import Agent, ApprovalRequest, PermissionRule, User
from app.schemas.permission import (
    ApprovalDecisionRequest,
    ApprovalRequestResponse,
    PermissionEvaluateRequest,
    PermissionEvaluateResponse,
    PermissionRuleCreateRequest,
    PermissionRuleResponse,
)
from app.security_engine.audit_logger import log_audit_event
from app.security_engine.policy_engine import (
    AccessRequestContext,
    evaluate_access_request,
)

router = APIRouter(
    tags=["permissions"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("/permissions", response_model=List[PermissionRuleResponse])
def list_permissions(
    agent_id: Optional[int] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[PermissionRuleResponse]:
    stmt = select(PermissionRule).where(PermissionRule.owner_id == current_user.id)
    if agent_id is not None:
        stmt = stmt.where(PermissionRule.agent_id == agent_id)
    rows = db.execute(stmt.order_by(PermissionRule.id.desc())).scalars().all()
    return [PermissionRuleResponse.model_validate(r) for r in rows]


@router.post("/permissions", response_model=PermissionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_permission(
    payload: PermissionRuleCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PermissionRuleResponse:
    agent = db.execute(
        select(Agent).where(Agent.id == payload.agent_id, Agent.owner_id == current_user.id)
    ).scalar_one_or_none()
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target agent not found.")
    if agent.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot grant permissions to a revoked agent.",
        )

    if ".." in payload.resource_pattern or "\\" in payload.resource_pattern:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid resource_pattern.",
        )

    if (
        not payload.allowed_categories
        or not payload.allowed_fields
        or not payload.operations
        or not payload.destination_allowlist
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="allowed_categories, allowed_fields, operations, and destination_allowlist must be non-empty.",
        )

    expires_at = (
        datetime.now(timezone.utc) + timedelta(minutes=payload.expires_in_minutes)
        if payload.expires_in_minutes is not None
        else None
    )

    rule = PermissionRule(
        owner_id=current_user.id,
        agent_id=agent.id,
        resource_type=payload.resource_type,
        resource_pattern=payload.resource_pattern.strip(),
        allowed_categories=payload.allowed_categories,
        max_sensitivity=payload.max_sensitivity,
        allowed_fields=payload.allowed_fields,
        operations=payload.operations,
        purpose=payload.purpose.strip(),
        destination_allowlist=payload.destination_allowlist,
        requires_approval=payload.requires_approval,
        effect=payload.effect,
        expires_at=expires_at,
        is_active=True,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=agent.id,
        event_type="permission_change",
        severity="info",
        decision=payload.effect,
        resource=f"{rule.resource_type}:{rule.resource_pattern}",
        operation=",".join(rule.operations),
        purpose=rule.purpose,
        destination=",".join(rule.destination_allowlist),
        reason=f"Created permission rule #{rule.id} for agent '{agent.name}'.",
        metadata={"expires_in_minutes": payload.expires_in_minutes},
    )
    return PermissionRuleResponse.model_validate(rule)


@router.post("/permissions/{rule_id}/revoke", response_model=PermissionRuleResponse)
def revoke_permission(
    rule_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PermissionRuleResponse:
    rule = db.execute(
        select(PermissionRule).where(
            PermissionRule.id == rule_id,
            PermissionRule.owner_id == current_user.id,
        )
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Permission rule not found.")

    rule.is_active = False
    rule.revoked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(rule)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=rule.agent_id,
        event_type="permission_change",
        severity="warning",
        decision="DENY",
        resource=f"{rule.resource_type}:{rule.resource_pattern}",
        operation="revoke_permission",
        purpose=rule.purpose,
        reason=f"Revoked permission rule #{rule.id}.",
    )
    return PermissionRuleResponse.model_validate(rule)


@router.post("/permissions/evaluate", response_model=PermissionEvaluateResponse)
def evaluate_permission(
    payload: PermissionEvaluateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PermissionEvaluateResponse:
    result = evaluate_access_request(
        db,
        AccessRequestContext(
            user_id=current_user.id,
            agent_id=payload.agent_id,
            resource_type=payload.resource_type,
            resource_id=payload.resource_id,
            category=payload.category,
            sensitivity=payload.sensitivity,
            operation=payload.operation,
            purpose=payload.purpose,
            destination=payload.destination,
            requested_fields=payload.requested_fields,
        ),
        create_approval_if_needed=False,
        record_audit=True,
    )
    return PermissionEvaluateResponse(
        decision=result.decision,
        reason=result.reason,
        matched_rule_id=result.matched_rule_id,
        allowed_fields=result.allowed_fields,
    )


@router.get("/approvals", response_model=List[ApprovalRequestResponse])
def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ApprovalRequestResponse]:
    stmt = select(ApprovalRequest).where(ApprovalRequest.owner_id == current_user.id)
    if status_filter:
        stmt = stmt.where(ApprovalRequest.status == status_filter)
    rows = db.execute(stmt.order_by(ApprovalRequest.created_at.desc())).scalars().all()
    return [ApprovalRequestResponse.model_validate(r) for r in rows]


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalRequestResponse)
def decide_approval(
    approval_id: int,
    payload: ApprovalDecisionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApprovalRequestResponse:
    req = db.execute(
        select(ApprovalRequest).where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.owner_id == current_user.id,
        )
    ).scalar_one_or_none()
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")
    if req.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval request is already '{req.status}'.",
        )

    req.status = "approved" if payload.decision == "approve" else "denied"
    req.decision_reason = payload.reason.strip()
    req.decided_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(req)

    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=req.agent_id,
        event_type="approval",
        severity="info" if req.status == "approved" else "warning",
        decision="ALLOW" if req.status == "approved" else "DENY",
        resource=req.resource_id,
        operation=req.operation,
        purpose=req.purpose,
        destination=req.destination,
        reason=f"User {req.status} request #{req.id}: {req.decision_reason}",
    )
    return ApprovalRequestResponse.model_validate(req)
