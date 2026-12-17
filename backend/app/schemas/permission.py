from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class PermissionRuleCreateRequest(BaseModel):
    agent_id: int
    resource_type: str = Field(pattern=r"^(email|file|calendar|memory|external_tool)$")
    resource_pattern: str = Field(min_length=1, max_length=255)
    allowed_categories: List[str] = Field(default_factory=list)
    max_sensitivity: str = Field(default="internal", pattern=r"^(public|internal|confidential|restricted)$")
    allowed_fields: List[str] = Field(default_factory=list)
    operations: List[str] = Field(default_factory=lambda: ["read"])
    purpose: str = Field(default="general", min_length=2, max_length=255)
    destination_allowlist: List[str] = Field(default_factory=lambda: ["agent_context"])
    requires_approval: bool = False
    effect: str = Field(default="ALLOW", pattern=r"^(ALLOW|DENY|REQUIRE_APPROVAL)$")
    expires_in_minutes: Optional[int] = Field(default=None, ge=1, le=525600)


class PermissionRuleResponse(BaseModel):
    id: int
    owner_id: int
    agent_id: int
    resource_type: str
    resource_pattern: str
    allowed_categories: List[str]
    max_sensitivity: str
    allowed_fields: List[str]
    operations: List[str]
    purpose: str
    destination_allowlist: List[str]
    requires_approval: bool
    effect: str
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class PermissionEvaluateRequest(BaseModel):
    agent_id: int
    resource_type: str
    resource_id: str
    category: str
    sensitivity: str = Field(pattern=r"^(public|internal|confidential|restricted)$")
    operation: str = Field(pattern=r"^(read|write|share|delete)$")
    purpose: str
    destination: str = "agent_context"
    requested_fields: List[str] = Field(default_factory=list)


class PermissionEvaluateResponse(BaseModel):
    decision: str
    reason: str
    matched_rule_id: Optional[int] = None
    allowed_fields: List[str] = Field(default_factory=list)


class ApprovalRequestResponse(BaseModel):
    id: int
    agent_id: int
    rule_id: Optional[int]
    resource_id: str
    operation: str
    purpose: str
    destination: str
    sensitivity: str
    status: str
    decision_reason: Optional[str]
    decided_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern=r"^(approve|deny)$")
    reason: str = Field(min_length=2, max_length=500)
