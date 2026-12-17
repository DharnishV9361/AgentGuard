from typing import Any, Dict, List
from pydantic import BaseModel


class ScenarioInfo(BaseModel):
    key: str
    title: str
    description: str
    expected_outcome: str


class ScenarioRunResponse(BaseModel):
    key: str
    title: str
    expected_outcome: str
    actual_outcome: str
    passed: bool
    summary: str
    details: Dict[str, Any]
    audit_events_created: List[int]
