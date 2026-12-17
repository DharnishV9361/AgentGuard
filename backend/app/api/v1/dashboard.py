from collections import Counter, defaultdict
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import (
    Agent,
    ApprovalRequest,
    AuditLog,
    FlowEvent,
    PermissionRule,
    ProvenanceNode,
    ThreatEvent,
    User,
)
from app.schemas.dashboard import (
    CategoryMetric,
    DashboardSummaryResponse,
    RecentActivityItem,
    TimeSeriesPoint,
)

router = APIRouter(
    prefix="/dashboard",
    tags=["dashboard"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    now = datetime.now(timezone.utc)

    total_agents = db.execute(
        select(func.count(Agent.id)).where(Agent.owner_id == current_user.id)
    ).scalar_one()
    active_agents = db.execute(
        select(func.count(Agent.id)).where(
            Agent.owner_id == current_user.id, Agent.status == "active"
        )
    ).scalar_one()

    rules = db.execute(
        select(PermissionRule).where(
            PermissionRule.owner_id == current_user.id,
            PermissionRule.is_active.is_(True),
            PermissionRule.revoked_at.is_(None),
        )
    ).scalars().all()
    active_permissions = sum(
        1
        for r in rules
        if r.expires_at is None or r.expires_at.replace(tzinfo=timezone.utc) > now
    )

    audit_rows = db.execute(
        select(AuditLog)
        .where(AuditLog.owner_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
    ).scalars().all()

    allowed_count = sum(
        1
        for a in audit_rows
        if a.event_type in {"access_decision", "tool_execution", "data_transfer"}
        and a.decision == "ALLOW"
    )
    denied_count = sum(
        1
        for a in audit_rows
        if a.decision in {"DENY", "BLOCK"}
    )
    flow_blocked = db.execute(
        select(func.count(FlowEvent.id)).where(
            FlowEvent.owner_id == current_user.id, FlowEvent.decision == "BLOCK"
        )
    ).scalar_one()
    blocked_actions = max(denied_count, flow_blocked)

    total_data_access_events = sum(
        1 for a in audit_rows if a.event_type in {"access_decision", "tool_execution", "data_transfer"}
    )

    pending_approvals = db.execute(
        select(func.count(ApprovalRequest.id)).where(
            ApprovalRequest.owner_id == current_user.id,
            ApprovalRequest.status == "pending",
        )
    ).scalar_one()

    threat_count = db.execute(
        select(func.count(ThreatEvent.id)).where(ThreatEvent.owner_id == current_user.id)
    ).scalar_one()
    security_alerts = threat_count + flow_blocked

    nodes = db.execute(
        select(ProvenanceNode).where(ProvenanceNode.owner_id == current_user.id)
    ).scalars().all()
    cat_counter = Counter(n.category for n in nodes)
    access_by_category = [
        CategoryMetric(category=cat, count=cnt) for cat, cnt in sorted(cat_counter.items())
    ]

    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"allowed": 0, "denied": 0, "threats": 0})
    for row in reversed(audit_rows[:100]):
        label = row.created_at.strftime("%H:%M")
        if row.decision == "ALLOW" and row.event_type != "auth":
            buckets[label]["allowed"] += 1
        elif row.decision in {"DENY", "BLOCK"}:
            buckets[label]["denied"] += 1
        if row.event_type == "prompt_injection":
            buckets[label]["threats"] += 1

    activity_over_time = [
        TimeSeriesPoint(
            label=label,
            allowed=vals["allowed"],
            denied=vals["denied"],
            threats=vals["threats"],
        )
        for label, vals in list(buckets.items())[-12:]
    ]

    incident_trends = [
        {"type": "Policy Denials", "count": sum(1 for a in audit_rows if a.decision == "DENY")},
        {"type": "Flow Blocks", "count": flow_blocked},
        {"type": "Injection Alerts", "count": threat_count},
    ]

    recent_activity = [
        RecentActivityItem(
            id=a.id,
            event_type=a.event_type,
            severity=a.severity,
            decision=a.decision,
            resource=a.resource,
            reason=a.reason,
            agent_id=a.agent_id,
            created_at=a.created_at.isoformat(),
        )
        for a in audit_rows[:10]
    ]

    return DashboardSummaryResponse(
        total_agents=total_agents,
        active_agents=active_agents,
        active_permissions=active_permissions,
        blocked_actions=blocked_actions,
        total_data_access_events=total_data_access_events,
        pending_approvals=pending_approvals,
        security_alerts=security_alerts,
        allowed_vs_denied={"allowed": allowed_count, "denied": blocked_actions},
        access_by_category=access_by_category,
        activity_over_time=activity_over_time,
        incident_trends=incident_trends,
        recent_activity=recent_activity,
    )
