from typing import Dict
from pydantic import BaseModel


class SettingsResponse(BaseModel):
    app_name: str
    app_env: str
    llm_provider: str
    llm_model: str
    chroma_enabled: bool
    external_api_key_configured: bool
    preferences: Dict[str, str]


class SettingsUpdateRequest(BaseModel):
    preferences: Dict[str, str]
