from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class FlowRuleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    source_sensitivity: str = Field(pattern=r"^(public|internal|confidential|restricted|\*)$")
    source_category: str = Field(default="*", min_length=1, max_length=64)
    destination: str = Field(min_length=1, max_length=255)
    action: str = Field(default="BLOCK", pattern=r"^(ALLOW|BLOCK|REQUIRE_APPROVAL)$")
    description: str = Field(default="", max_length=500)


class FlowRuleResponse(BaseModel):
    id: int
    name: str
    source_sensitivity: str
    source_category: str
    destination: str
    action: str
    is_active: bool
    description: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FlowEventResponse(BaseModel):
    id: int
    agent_id: int
    source_data_id: str
    source_sensitivity: str
    source_category: str
    destination: str
    tool_name: str
    decision: str
    matched_rule_id: Optional[int]
    reason: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FlowEvaluateRequest(BaseModel):
    agent_id: int
    source_data_id: str
    source_sensitivity: str = Field(pattern=r"^(public|internal|confidential|restricted)$")
    source_category: str
    destination: str
    tool_name: str = "outbound_gateway"
