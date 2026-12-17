from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class ThreatScanRequest(BaseModel):
    source: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=10000)
    agent_id: Optional[int] = None


class ThreatScanResponse(BaseModel):
    is_suspicious: bool
    severity: str
    matched_patterns: List[str]
    action_taken: str
    isolated_content_preview: str


class ThreatEventResponse(BaseModel):
    id: int
    agent_id: Optional[int]
    source: str
    detector: str
    severity: str
    matched_patterns: List[str]
    action_taken: str
    excerpt_redacted: str
    created_at: datetime

    model_config = {"from_attributes": True}
