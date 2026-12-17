from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import MemoryDeletionLog, User
from app.memory.store import create_memory_record, forget_memory, list_memories
from app.schemas.memory import (
    MemoryCreateRequest,
    MemoryDeletionLogResponse,
    MemoryForgetResponse,
    MemoryRecordResponse,
)

router = APIRouter(
    prefix="/memory",
    tags=["memory"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("", response_model=List[MemoryRecordResponse])
def get_memories(
    q: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[MemoryRecordResponse]:
    rows = list_memories(db, current_user.id, query=q)
    return [MemoryRecordResponse.model_validate(r) for r in rows]


@router.post("", response_model=MemoryRecordResponse, status_code=status.HTTP_201_CREATED)
def add_memory(
    payload: MemoryCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MemoryRecordResponse:
    try:
        rec = create_memory_record(
            db,
            owner_id=current_user.id,
            agent_id=payload.agent_id,
            source_data_id=payload.source_data_id,
            source_type=payload.source_type,
            category=payload.category,
            sensitivity=payload.sensitivity,
            content=payload.content,
            parent_memory_id=payload.parent_memory_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return MemoryRecordResponse.model_validate(rec)


@router.get("/deletions", response_model=List[MemoryDeletionLogResponse])
def get_deletion_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[MemoryDeletionLogResponse]:
    rows = db.execute(
        select(MemoryDeletionLog)
        .where(MemoryDeletionLog.owner_id == current_user.id)
        .order_by(MemoryDeletionLog.deleted_at.desc())
    ).scalars().all()
    return [MemoryDeletionLogResponse.model_validate(r) for r in rows]


@router.delete("/{memory_id}", response_model=MemoryForgetResponse)
def delete_memory_endpoint(
    memory_id: int,
    cascade: bool = Query(default=True),
    reason: str = Query(default="User requested selective memory deletion."),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MemoryForgetResponse:
    log_entry = forget_memory(
        db,
        owner_id=current_user.id,
        memory_id=memory_id,
        cascade=cascade,
        reason=reason,
    )
    if log_entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Memory record not found.")
    return MemoryForgetResponse(
        memory_key=log_entry.memory_key,
        removed_records_count=log_entry.removed_records_count,
        removed_vectors_count=log_entry.removed_vectors_count,
        invalidated_dependents_count=log_entry.invalidated_dependents_count,
        external_provider_notice=log_entry.external_provider_notice,
    )
