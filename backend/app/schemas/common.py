"""Shared Pydantic schema helpers."""
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    database: str
    llm_provider: str
    timestamp: str
