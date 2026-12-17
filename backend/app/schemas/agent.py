from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AgentCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    role: str = Field(default="personal_assistant", min_length=2, max_length=64)
    trust_level: str = Field(default="restricted", pattern=r"^(untrusted|restricted|standard)$")
    allowed_tools: List[str] = Field(default_factory=list)


class AgentUpdateRequest(BaseModel):
    description: Optional[str] = Field(default=None, max_length=500)
    status: Optional[str] = Field(default=None, pattern=r"^(active|inactive|revoked)$")
    trust_level: Optional[str] = Field(default=None, pattern=r"^(untrusted|restricted|standard)$")
    allowed_tools: Optional[List[str]] = None


class AgentResponse(BaseModel):
    id: int
    owner_id: int
    name: str
    description: str
    role: str
    status: str
    trust_level: str
    allowed_tools: List[str]
    llm_provider: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AgentExecuteRequest(BaseModel):
    task_prompt: str = Field(min_length=2, max_length=1000)
    tool_name: str = Field(min_length=2, max_length=64)
    resource_id: str = Field(min_length=1, max_length=255)
    operation: str = Field(default="read", pattern=r"^(read|write|share|delete)$")
    purpose: str = Field(default="general", min_length=2, max_length=255)
    destination: str = Field(default="agent_context", min_length=2, max_length=255)


class AgentExecuteResponse(BaseModel):
    decision: str
    reason: str
    agent_id: int
    tool_name: str
    resource_id: str
    data: Optional[Dict[str, Any]] = None
    threats_detected: List[str] = Field(default_factory=list)
    provenance_data_id: Optional[str] = None
    approval_request_id: Optional[int] = None
    agent_summary: Optional[str] = None
