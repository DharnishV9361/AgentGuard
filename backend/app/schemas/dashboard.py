from typing import Any, Dict, List
from pydantic import BaseModel


class CategoryMetric(BaseModel):
    category: str
    count: int


class TimeSeriesPoint(BaseModel):
    label: str
    allowed: int
    denied: int
    threats: int = 0


class RecentActivityItem(BaseModel):
    id: int
    event_type: str
    severity: str
    decision: str
    resource: str
    reason: str
    agent_id: int | None = None
    created_at: str


class DashboardSummaryResponse(BaseModel):
    total_agents: int
    active_agents: int
    active_permissions: int
    blocked_actions: int
    total_data_access_events: int
    pending_approvals: int
    security_alerts: int
    allowed_vs_denied: Dict[str, int]
    access_by_category: List[CategoryMetric]
    activity_over_time: List[TimeSeriesPoint]
    incident_trends: List[Dict[str, Any]]
    recent_activity: List[RecentActivityItem]
