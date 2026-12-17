"""Selective Forgetting and Memory Management Service (Module 7)."""

from collections import deque
from typing import List, Optional
import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import Agent, MemoryDeletionLog, MemoryRecord
from app.memory.vector_backend import vector_store
from app.security_engine.audit_logger import log_audit_event

EXTERNAL_ERASURE_NOTICE = (
    "AgentGuard erased the record(s) from application-managed SQLite storage and vector index. "
    "Note: If derived summaries were previously transmitted to an external third-party LLM provider, "
    "AgentGuard cannot verify or enforce remote erasure on third-party systems."
)


def create_memory_record(
    db: Session,
    *,
    owner_id: int,
    agent_id: Optional[int],
    source_data_id: str,
    source_type: str,
    category: str,
    sensitivity: str,
    content: str,
    parent_memory_id: Optional[int] = None,
) -> MemoryRecord:
    if agent_id is not None:
        owned_agent = db.execute(
            select(Agent).where(Agent.id == agent_id, Agent.owner_id == owner_id)
        ).scalar_one_or_none()
        if owned_agent is None:
            raise ValueError("Target agent not found for current user.")

    if parent_memory_id is not None:
        parent = db.execute(
            select(MemoryRecord).where(
                MemoryRecord.id == parent_memory_id,
                MemoryRecord.owner_id == owner_id,
            )
        ).scalar_one_or_none()
        if parent is None:
            raise ValueError("Parent memory record not found for current user.")

    memory_key = f"mem-{uuid.uuid4().hex[:10]}"
    vector_id = vector_store.upsert_memory(
        memory_key,
        content,
        {"owner_id": owner_id, "category": category, "sensitivity": sensitivity},
    )
    rec = MemoryRecord(
        memory_key=memory_key,
        owner_id=owner_id,
        agent_id=agent_id,
        source_data_id=source_data_id,
        source_type=source_type,
        category=category,
        sensitivity=sensitivity,
        content=content,
        parent_memory_id=parent_memory_id,
        vector_id=vector_id,
        status="active",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def list_memories(db: Session, owner_id: int, query: Optional[str] = None) -> List[MemoryRecord]:
    stmt = select(MemoryRecord).where(MemoryRecord.owner_id == owner_id)
    if query:
        like = f"%{query.strip()}%"
        stmt = stmt.where(
            or_(
                MemoryRecord.content.ilike(like),
                MemoryRecord.source_data_id.ilike(like),
                MemoryRecord.category.ilike(like),
                MemoryRecord.memory_key.ilike(like),
            )
        )
    return list(db.execute(stmt.order_by(MemoryRecord.created_at.desc())).scalars().all())


def _collect_dependents(db: Session, owner_id: int, root_id: int) -> List[MemoryRecord]:
    """Breadth-first traversal to find all derived/dependent memory records."""
    dependents: List[MemoryRecord] = []
    queue = deque([root_id])
    seen = {root_id}
    while queue:
        current_id = queue.popleft()
        children = db.execute(
            select(MemoryRecord).where(
                MemoryRecord.owner_id == owner_id,
                MemoryRecord.parent_memory_id == current_id,
            )
        ).scalars().all()
        for child in children:
            if child.id not in seen:
                seen.add(child.id)
                dependents.append(child)
                queue.append(child.id)
    return dependents


def forget_memory(
    db: Session,
    *,
    owner_id: int,
    memory_id: int,
    cascade: bool = True,
    reason: str = "User requested selective forgetting.",
) -> Optional[MemoryDeletionLog]:
    """Delete a managed memory record and handle vector + dependent lineage."""
    target = db.execute(
        select(MemoryRecord).where(
            MemoryRecord.id == memory_id,
            MemoryRecord.owner_id == owner_id,
        )
    ).scalar_one_or_none()
    if target is None:
        return None

    dependents = _collect_dependents(db, owner_id, target.id)
    removed_records = 0
    removed_vectors = 0
    invalidated_dependents = 0

    # Handle dependent records first (reverse order for FK safety)
    for dep in reversed(dependents):
        removed_vectors += vector_store.delete_vector(dep.vector_id)
        if cascade:
            db.delete(dep)
            removed_records += 1
        else:
            dep.parent_memory_id = None
            dep.status = "invalidated"
            dep.vector_id = None
            invalidated_dependents += 1

    removed_vectors += vector_store.delete_vector(target.vector_id)
    target_key = target.memory_key
    target_agent_id = target.agent_id
    db.delete(target)
    removed_records += 1

    deletion_log = MemoryDeletionLog(
        owner_id=owner_id,
        memory_key=target_key,
        deletion_scope="cascade_managed" if cascade else "root_deleted_dependents_invalidated",
        removed_records_count=removed_records,
        removed_vectors_count=removed_vectors,
        invalidated_dependents_count=invalidated_dependents,
        external_provider_notice=EXTERNAL_ERASURE_NOTICE,
        reason=reason,
    )
    db.add(deletion_log)
    db.commit()
    db.refresh(deletion_log)

    log_audit_event(
        db,
        owner_id=owner_id,
        agent_id=target_agent_id,
        event_type="memory_deletion",
        severity="info",
        decision="ALLOW",
        resource=f"memory:{target_key}",
        operation="selective_forget",
        purpose="privacy_erasure",
        reason=reason,
        metadata={
            "removed_records": removed_records,
            "removed_vectors": removed_vectors,
            "invalidated_dependents": invalidated_dependents,
            "cascade": cascade,
        },
    )
    return deletion_log
