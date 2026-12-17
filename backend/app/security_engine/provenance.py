"""Data Provenance Tracker (Module 4).

Tracks origin, category, sensitivity, taint labels, agent accesses, derived
information, and outbound transfers as a structured directed graph.
"""

from typing import Any, Dict, List, Optional
import uuid
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import ProvenanceEdge, ProvenanceNode


def get_provenance_graph(db: Session, owner_id: int) -> Dict[str, Any]:
    nodes = db.execute(
        select(ProvenanceNode)
        .where(ProvenanceNode.owner_id == owner_id)
        .order_by(ProvenanceNode.created_at.desc())
    ).scalars().all()
    edges = db.execute(
        select(ProvenanceEdge)
        .where(ProvenanceEdge.owner_id == owner_id)
        .order_by(ProvenanceEdge.created_at.desc())
    ).scalars().all()
    return {"nodes": nodes, "edges": edges}


def get_item_lineage(db: Session, owner_id: int, data_id: str) -> Optional[Dict[str, Any]]:
    node = db.execute(
        select(ProvenanceNode).where(
            ProvenanceNode.owner_id == owner_id,
            ProvenanceNode.data_id == data_id,
        )
    ).scalar_one_or_none()
    if node is None:
        return None

    edges = db.execute(
        select(ProvenanceEdge)
        .where(
            ProvenanceEdge.owner_id == owner_id,
            or_(
                ProvenanceEdge.source_node_id == node.id,
                ProvenanceEdge.target_node_id == node.id,
            ),
        )
        .order_by(ProvenanceEdge.created_at.asc())
    ).scalars().all()

    related_ids = {node.id}
    for edge in edges:
        related_ids.add(edge.source_node_id)
        related_ids.add(edge.target_node_id)

    related_nodes = db.execute(
        select(ProvenanceNode).where(
            ProvenanceNode.owner_id == owner_id,
            ProvenanceNode.id.in_(related_ids),
        )
    ).scalars().all()

    return {
        "item": node,
        "related_nodes": related_nodes,
        "edges": edges,
    }


def record_transfer_provenance(
    db: Session,
    *,
    owner_id: int,
    agent_id: int,
    source_data_id: str,
    category: str,
    sensitivity: str,
    tool_name: str,
    destination: str,
    decision: str,
    taint_labels: Optional[List[str]] = None,
) -> Optional[str]:
    """Record an outbound transfer or blocked exfiltration attempt in the provenance graph."""
    source_node = db.execute(
        select(ProvenanceNode).where(
            ProvenanceNode.owner_id == owner_id,
            ProvenanceNode.data_id == source_data_id,
        )
    ).scalar_one_or_none()

    if source_node is None:
        source_node = ProvenanceNode(
            data_id=source_data_id,
            owner_id=owner_id,
            source=source_data_id,
            category=category,
            sensitivity=sensitivity,
            node_type="source_data",
            summary=f"Origin item {source_data_id}",
            taint_labels=list(taint_labels or []),
        )
        db.add(source_node)
        db.flush()

    target_id = f"out:{agent_id}:{uuid.uuid4().hex[:10]}"
    target_node = ProvenanceNode(
        data_id=target_id,
        owner_id=owner_id,
        source=source_data_id,
        category=category,
        sensitivity=sensitivity,
        node_type="outbound_payload",
        summary=f"{decision} transfer to {destination}",
        taint_labels=list(set((source_node.taint_labels or []) + (taint_labels or []))),
    )
    db.add(target_node)
    db.flush()

    edge = ProvenanceEdge(
        owner_id=owner_id,
        source_node_id=source_node.id,
        target_node_id=target_node.id,
        agent_id=agent_id,
        tool_name=tool_name,
        operation="share",
        destination=destination,
        decision=decision,
    )
    db.add(edge)
    db.commit()
    return target_id
