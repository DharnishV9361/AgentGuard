from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel


class ProvenanceNodeResponse(BaseModel):
    id: int
    data_id: str
    source: str
    category: str
    sensitivity: str
    node_type: str
    summary: str
    taint_labels: List[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class ProvenanceEdgeResponse(BaseModel):
    id: int
    source_node_id: int
    target_node_id: int
    agent_id: Optional[int]
    tool_name: str
    operation: str
    destination: str
    permission_rule_id: Optional[int]
    decision: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ProvenanceGraphResponse(BaseModel):
    nodes: List[ProvenanceNodeResponse]
    edges: List[ProvenanceEdgeResponse]
