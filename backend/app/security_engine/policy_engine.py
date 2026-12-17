"""Deterministic Intelligent Permission Engine (Module 3).

Implements RBAC + ABAC with strict least-privilege and default-DENY semantics.
The AI model is never permitted to override or modify decisions made here.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Agent, ApprovalRequest, PermissionRule, ProvenanceEdge, ProvenanceNode
from app.security_engine.audit_logger import log_audit_event

SENSITIVITY_RANK: Dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


@dataclass
class AccessRequestContext:
    user_id: int
    agent_id: int
    resource_type: str
    resource_id: str
    category: str
    sensitivity: str
    operation: str
    purpose: str
    destination: str = "agent_context"
    tool_name: Optional[str] = None
    requested_fields: List[str] = field(default_factory=list)


@dataclass
class PolicyDecision:
    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL
    reason: str
    matched_rule_id: Optional[int] = None
    allowed_fields: List[str] = field(default_factory=list)
    approval_request_id: Optional[int] = None


def is_safe_resource_id(resource_id: str) -> bool:
    """Reject path traversal segments, backslashes, null bytes, or empty segments."""
    if not resource_id or "\x00" in resource_id or "\\" in resource_id:
        return False
    if resource_id.startswith("/"):
        return False
    parts = resource_id.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        return False
    return True


def _rule_matches(rule: PermissionRule, ctx: AccessRequestContext, now: datetime) -> bool:
    """Return True if rule is valid, unexpired, unrevoked, and matches all context attributes."""
    if not is_safe_resource_id(ctx.resource_id):
        return False
    if not rule.is_active or rule.revoked_at is not None:
        return False

    if rule.expires_at is not None:
        exp = rule.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            return False

    if rule.resource_type != ctx.resource_type:
        return False

    if not fnmatchcase(ctx.resource_id, rule.resource_pattern):
        return False

    categories = rule.allowed_categories or []
    if "*" not in categories and ctx.category not in categories:
        return False

    req_rank = SENSITIVITY_RANK.get(ctx.sensitivity, 99)
    max_rank = SENSITIVITY_RANK.get(rule.max_sensitivity, -1)
    if req_rank > max_rank:
        return False

    operations = rule.operations or []
    if "*" not in operations and ctx.operation not in operations:
        return False

    if rule.purpose != "*" and rule.purpose != ctx.purpose:
        return False

    dest_allowlist = rule.destination_allowlist or ["agent_context"]
    if "*" not in dest_allowlist and ctx.destination not in dest_allowlist:
        return False

    return True


def filter_fields(payload: Dict[str, Any], allowed_fields: List[str]) -> Dict[str, Any]:
    """Enforce field-level permissions on returned tool payloads."""
    if not allowed_fields:
        return {}
    if "*" in allowed_fields:
        return dict(payload)
    return {k: v for k, v in payload.items() if k in allowed_fields}


def evaluate_access_request(
    db: Session,
    ctx: AccessRequestContext,
    *,
    create_approval_if_needed: bool = True,
    record_audit: bool = True,
) -> PolicyDecision:
    """Deterministically evaluate an agent access request against active policies."""
    now = datetime.now(timezone.utc)

    agent = db.execute(
        select(Agent).where(Agent.id == ctx.agent_id, Agent.owner_id == ctx.user_id)
    ).scalar_one_or_none()

    if agent is None:
        decision = PolicyDecision(
            decision="DENY",
            reason="Agent does not exist or is not owned by the authenticated user.",
        )
        if record_audit:
            log_audit_event(
                db,
                owner_id=ctx.user_id,
                agent_id=None,
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{ctx.resource_type}:{ctx.resource_id}",
                operation=ctx.operation,
                purpose=ctx.purpose,
                destination=ctx.destination,
                reason=decision.reason,
            )
        return decision

    if agent.status != "active":
        decision = PolicyDecision(
            decision="DENY",
            reason=f"Agent '{agent.name}' status is '{agent.status}'; only active agents may access resources.",
        )
        if record_audit:
            log_audit_event(
                db,
                owner_id=ctx.user_id,
                agent_id=agent.id,
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{ctx.resource_type}:{ctx.resource_id}",
                operation=ctx.operation,
                purpose=ctx.purpose,
                destination=ctx.destination,
                reason=decision.reason,
            )
        return decision

    if ctx.tool_name and ctx.tool_name not in (agent.allowed_tools or []):
        decision = PolicyDecision(
            decision="DENY",
            reason=f"Tool '{ctx.tool_name}' is not enabled in agent '{agent.name}' tool allowlist.",
        )
        if record_audit:
            log_audit_event(
                db,
                owner_id=ctx.user_id,
                agent_id=agent.id,
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{ctx.resource_type}:{ctx.resource_id}",
                operation=ctx.operation,
                purpose=ctx.purpose,
                destination=ctx.destination,
                reason=decision.reason,
                metadata={"tool_name": ctx.tool_name},
            )
        return decision

    rules = db.execute(
        select(PermissionRule).where(
            PermissionRule.owner_id == ctx.user_id,
            PermissionRule.agent_id == agent.id,
        )
    ).scalars().all()

    matching = [r for r in rules if _rule_matches(r, ctx, now)]

    # Explicit DENY rules always take highest precedence
    explicit_denies = [r for r in matching if r.effect == "DENY"]
    if explicit_denies:
        rule = explicit_denies[0]
        reason = (
            f"Explicit DENY rule #{rule.id} blocked {ctx.operation} on "
            f"{ctx.resource_type}:{ctx.resource_id}."
        )
        if record_audit:
            log_audit_event(
                db,
                owner_id=ctx.user_id,
                agent_id=agent.id,
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{ctx.resource_type}:{ctx.resource_id}",
                operation=ctx.operation,
                purpose=ctx.purpose,
                destination=ctx.destination,
                reason=reason,
                metadata={"matched_rule_id": rule.id},
            )
        return PolicyDecision(decision="DENY", reason=reason, matched_rule_id=rule.id)

    allow_or_approval = [r for r in matching if r.effect in {"ALLOW", "REQUIRE_APPROVAL"}]
    if not allow_or_approval:
        # Distinguish expired/revoked rules in explanation for clarity while keeping default-DENY
        expired_or_revoked = [
            r
            for r in rules
            if r.resource_type == ctx.resource_type
            and fnmatchcase(ctx.resource_id, r.resource_pattern)
            and (
                r.revoked_at is not None
                or not r.is_active
                or (
                    r.expires_at is not None
                    and (
                        r.expires_at.replace(tzinfo=timezone.utc)
                        if r.expires_at.tzinfo is None
                        else r.expires_at
                    )
                    <= now
                )
            )
        ]
        if expired_or_revoked:
            reason = (
                f"Default-DENY: matching rule #{expired_or_revoked[0].id} for "
                f"{ctx.resource_type}:{ctx.resource_id} has expired or been revoked."
            )
        else:
            reason = (
                f"Default-DENY: no active permission grants '{ctx.operation}' on "
                f"{ctx.resource_type}:{ctx.resource_id} (category={ctx.category}, "
                f"sensitivity={ctx.sensitivity}, purpose={ctx.purpose}, destination={ctx.destination})."
            )
        if record_audit:
            log_audit_event(
                db,
                owner_id=ctx.user_id,
                agent_id=agent.id,
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{ctx.resource_type}:{ctx.resource_id}",
                operation=ctx.operation,
                purpose=ctx.purpose,
                destination=ctx.destination,
                reason=reason,
            )
        return PolicyDecision(decision="DENY", reason=reason)

    # Prefer ALLOW over REQUIRE_APPROVAL only if an ALLOW rule does not require approval
    selected = sorted(
        allow_or_approval,
        key=lambda r: (0 if (r.effect == "ALLOW" and not r.requires_approval) else 1, r.id),
    )[0]

    needs_approval = selected.effect == "REQUIRE_APPROVAL" or selected.requires_approval
    if needs_approval:
        approved = db.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.owner_id == ctx.user_id,
                ApprovalRequest.agent_id == agent.id,
                ApprovalRequest.rule_id == selected.id,
                ApprovalRequest.resource_id == ctx.resource_id,
                ApprovalRequest.operation == ctx.operation,
                ApprovalRequest.purpose == ctx.purpose,
                ApprovalRequest.destination == ctx.destination,
                ApprovalRequest.status == "approved",
            )
        ).scalar_one_or_none()

        if approved is None:
            approval_id = None
            if create_approval_if_needed:
                existing_pending = db.execute(
                    select(ApprovalRequest).where(
                        ApprovalRequest.owner_id == ctx.user_id,
                        ApprovalRequest.agent_id == agent.id,
                        ApprovalRequest.resource_id == ctx.resource_id,
                        ApprovalRequest.operation == ctx.operation,
                        ApprovalRequest.purpose == ctx.purpose,
                        ApprovalRequest.destination == ctx.destination,
                        ApprovalRequest.status == "pending",
                    )
                ).scalar_one_or_none()
                if existing_pending is None:
                    req = ApprovalRequest(
                        owner_id=ctx.user_id,
                        agent_id=agent.id,
                        rule_id=selected.id,
                        resource_id=ctx.resource_id,
                        operation=ctx.operation,
                        purpose=ctx.purpose,
                        destination=ctx.destination,
                        sensitivity=ctx.sensitivity,
                        status="pending",
                    )
                    db.add(req)
                    db.commit()
                    db.refresh(req)
                    approval_id = req.id
                else:
                    approval_id = existing_pending.id

            reason = (
                f"Rule #{selected.id} requires explicit user approval before '{ctx.operation}' "
                f"on {ctx.resource_type}:{ctx.resource_id}."
            )
            if record_audit:
                log_audit_event(
                    db,
                    owner_id=ctx.user_id,
                    agent_id=agent.id,
                    event_type="access_decision",
                    severity="info",
                    decision="REQUIRE_APPROVAL",
                    resource=f"{ctx.resource_type}:{ctx.resource_id}",
                    operation=ctx.operation,
                    purpose=ctx.purpose,
                    destination=ctx.destination,
                    reason=reason,
                    metadata={"matched_rule_id": selected.id, "approval_request_id": approval_id},
                )
            return PolicyDecision(
                decision="REQUIRE_APPROVAL",
                reason=reason,
                matched_rule_id=selected.id,
                allowed_fields=list(selected.allowed_fields or []),
                approval_request_id=approval_id,
            )

    allowed_fields = list(selected.allowed_fields) if selected.allowed_fields is not None else []
    if ctx.requested_fields and "*" not in allowed_fields:
        allowed_fields = [f for f in allowed_fields if f in ctx.requested_fields]

    reason = (
        f"Permitted by rule #{selected.id} for purpose '{ctx.purpose}' "
        f"(max_sensitivity={selected.max_sensitivity}, destination={ctx.destination})."
    )
    if record_audit:
        log_audit_event(
            db,
            owner_id=ctx.user_id,
            agent_id=agent.id,
            event_type="access_decision",
            severity="info",
            decision="ALLOW",
            resource=f"{ctx.resource_type}:{ctx.resource_id}",
            operation=ctx.operation,
            purpose=ctx.purpose,
            destination=ctx.destination,
            reason=reason,
            metadata={"matched_rule_id": selected.id, "allowed_fields": allowed_fields},
        )
    return PolicyDecision(
        decision="ALLOW",
        reason=reason,
        matched_rule_id=selected.id,
        allowed_fields=allowed_fields,
    )


def record_read_provenance(
    db: Session,
    *,
    owner_id: int,
    agent_id: int,
    tool_name: str,
    resource_type: str,
    resource_id: str,
    category: str,
    sensitivity: str,
    title: str,
    matched_rule_id: Optional[int],
    taint_labels: Optional[List[str]] = None,
) -> str:
    """Create structured provenance nodes and edges for an authorized tool read."""
    source_key = f"{resource_type}:{resource_id}"
    source_node = db.execute(
        select(ProvenanceNode).where(
            ProvenanceNode.owner_id == owner_id,
            ProvenanceNode.data_id == source_key,
        )
    ).scalar_one_or_none()

    if source_node is None:
        source_node = ProvenanceNode(
            data_id=source_key,
            owner_id=owner_id,
            source=f"{tool_name}:{resource_id}",
            category=category,
            sensitivity=sensitivity,
            node_type="source_data",
            summary=title[:240],
            taint_labels=list(taint_labels or []),
        )
        db.add(source_node)
        db.flush()

    derived_id = f"ctx:{agent_id}:{uuid.uuid4().hex[:10]}"
    derived_node = ProvenanceNode(
        data_id=derived_id,
        owner_id=owner_id,
        source=source_key,
        category=category,
        sensitivity=sensitivity,
        node_type="derived_data",
        summary=f"Agent #{agent_id} read via {tool_name}: {title[:180]}",
        taint_labels=list(set((source_node.taint_labels or []) + (taint_labels or []))),
    )
    db.add(derived_node)
    db.flush()

    edge = ProvenanceEdge(
        owner_id=owner_id,
        source_node_id=source_node.id,
        target_node_id=derived_node.id,
        agent_id=agent_id,
        tool_name=tool_name,
        operation="read",
        destination="agent_context",
        permission_rule_id=matched_rule_id,
        decision="ALLOW",
    )
    db.add(edge)
    db.commit()
    return derived_id
