from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class AuditLogResponse(BaseModel):
    id: int
    owner_id: Optional[int]
    agent_id: Optional[int]
    event_type: str
    severity: str
    decision: str
    resource: str
    operation: str
    purpose: str
    destination: str
    reason: str
    metadata_json: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogListResponse(BaseModel):
    total: int
    items: List[AuditLogResponse]
