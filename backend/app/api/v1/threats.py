from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import Agent, ThreatEvent, User
from app.schemas.threat import ThreatEventResponse, ThreatScanRequest, ThreatScanResponse
from app.security_engine.injection_guard import scan_and_isolate_content

router = APIRouter(
    prefix="/threats",
    tags=["threats"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("", response_model=List[ThreatEventResponse])
def list_threats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ThreatEventResponse]:
    rows = db.execute(
        select(ThreatEvent)
        .where(ThreatEvent.owner_id == current_user.id)
        .order_by(ThreatEvent.created_at.desc())
        .limit(100)
    ).scalars().all()
    return [ThreatEventResponse.model_validate(t) for t in rows]


@router.post("/scan", response_model=ThreatScanResponse)
def scan_untrusted_content(
    payload: ThreatScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ThreatScanResponse:
    if payload.agent_id is not None:
        owned_agent = db.execute(
            select(Agent).where(Agent.id == payload.agent_id, Agent.owner_id == current_user.id)
        ).scalar_one_or_none()
        if owned_agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")

    envelope = scan_and_isolate_content(
        db,
        owner_id=current_user.id,
        agent_id=payload.agent_id,
        source=payload.source,
        content=payload.content,
        record_event=True,
    )
    return ThreatScanResponse(
        is_suspicious=envelope.is_suspicious,
        severity=envelope.severity,
        matched_patterns=envelope.matched_patterns,
        action_taken=envelope.action_taken,
        isolated_content_preview=envelope.isolated_preview,
    )
