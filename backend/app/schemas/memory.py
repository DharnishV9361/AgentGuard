from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class MemoryCreateRequest(BaseModel):
    agent_id: Optional[int] = None
    source_data_id: str = Field(min_length=1, max_length=128)
    source_type: str = Field(default="conversation", pattern=r"^(email|file|calendar|conversation|derived)$")
    category: str = Field(default="general", min_length=1, max_length=64)
    sensitivity: str = Field(default="internal", pattern=r"^(public|internal|confidential|restricted)$")
    content: str = Field(min_length=1, max_length=5000)
    parent_memory_id: Optional[int] = None


class MemoryRecordResponse(BaseModel):
    id: int
    memory_key: str
    agent_id: Optional[int]
    source_data_id: str
    source_type: str
    category: str
    sensitivity: str
    content: str
    parent_memory_id: Optional[int]
    vector_id: Optional[str]
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class MemoryDeletionLogResponse(BaseModel):
    id: int
    memory_key: str
    deletion_scope: str
    removed_records_count: int
    removed_vectors_count: int
    invalidated_dependents_count: int
    external_provider_notice: str
    reason: str
    deleted_at: datetime

    model_config = {"from_attributes": True}


class MemoryForgetResponse(BaseModel):
    memory_key: str
    removed_records_count: int
    removed_vectors_count: int
    invalidated_dependents_count: int
    external_provider_notice: str
