from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.db.base import get_db
from app.db.models import User
from app.schemas.provenance import (
    ProvenanceEdgeResponse,
    ProvenanceGraphResponse,
    ProvenanceNodeResponse,
)
from app.security_engine.provenance import get_item_lineage, get_provenance_graph

router = APIRouter(
    prefix="/provenance",
    tags=["provenance"],
    dependencies=[Depends(enforce_api_rate_limit)],
)


@router.get("/graph", response_model=ProvenanceGraphResponse)
def fetch_provenance_graph(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProvenanceGraphResponse:
    data = get_provenance_graph(db, current_user.id)
    return ProvenanceGraphResponse(
        nodes=[ProvenanceNodeResponse.model_validate(n) for n in data["nodes"]],
        edges=[ProvenanceEdgeResponse.model_validate(e) for e in data["edges"]],
    )


@router.get("/items/{data_id:path}", response_model=Dict[str, Any])
def fetch_item_lineage(
    data_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    lineage = get_item_lineage(db, current_user.id, data_id)
    if lineage is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Provenance item not found.",
        )
    return {
        "item": ProvenanceNodeResponse.model_validate(lineage["item"]),
        "related_nodes": [ProvenanceNodeResponse.model_validate(n) for n in lineage["related_nodes"]],
        "edges": [ProvenanceEdgeResponse.model_validate(e) for e in lineage["edges"]],
    }
