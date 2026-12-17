from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import AuditLog, User
from app.schemas.audit import AuditLogListResponse, AuditLogResponse

router = APIRouter(
    prefix="/audit",
    tags=["audit"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    agent_id: Optional[int] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    filters = [AuditLog.owner_id == current_user.id]
    if agent_id is not None:
        filters.append(AuditLog.agent_id == agent_id)
    if event_type:
        filters.append(AuditLog.event_type == event_type)
    if severity:
        filters.append(AuditLog.severity == severity)
    if decision:
        filters.append(AuditLog.decision == decision)
    if start_date:
        try:
            dt_start = datetime.fromisoformat(start_date)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid start_date format. Expected YYYY-MM-DD or ISO-8601.",
            ) from exc
        if dt_start.tzinfo is None:
            dt_start = dt_start.replace(tzinfo=timezone.utc)
        filters.append(AuditLog.created_at >= dt_start)
    if end_date:
        try:
            dt_end = datetime.fromisoformat(end_date)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid end_date format. Expected YYYY-MM-DD or ISO-8601.",
            ) from exc
        if dt_end.tzinfo is None:
            dt_end = dt_end.replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
        filters.append(AuditLog.created_at <= dt_end)

    total = db.execute(select(func.count(AuditLog.id)).where(*filters)).scalar_one()
    rows = db.execute(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    ).scalars().all()

    return AuditLogListResponse(
        total=total,
        items=[AuditLogResponse.model_validate(r) for r in rows],
    )
