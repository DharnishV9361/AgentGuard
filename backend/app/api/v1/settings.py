from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import enforce_api_rate_limit, get_current_user
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import SystemSetting, User
from app.schemas.settings import SettingsResponse, SettingsUpdateRequest
from app.security_engine.audit_logger import log_audit_event

router = APIRouter(
    prefix="/settings",
    tags=["settings"],
    dependencies=[Depends(enforce_api_rate_limit)],
)

ALLOWED_PREF_KEYS = {
    "default_policy_mode",
    "llm_provider",
    "prompt_injection_mode",
    "chroma_enabled",
}


@router.get("", response_model=SettingsResponse)
def get_system_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SettingsResponse:
    cfg = get_settings()
    rows = db.execute(
        select(SystemSetting).where(SystemSetting.owner_id == current_user.id)
    ).scalars().all()
    prefs = {r.key: r.value for r in rows}

    return SettingsResponse(
        app_name=cfg.APP_NAME,
        app_env=cfg.APP_ENV,
        llm_provider=prefs.get("llm_provider", cfg.LLM_PROVIDER),
        llm_model=cfg.LLM_MODEL,
        chroma_enabled=cfg.CHROMA_ENABLED,
        external_api_key_configured=bool(cfg.EXTERNAL_LLM_API_KEY),
        preferences=prefs,
    )


@router.patch("", response_model=SettingsResponse)
def update_system_settings(
    payload: SettingsUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SettingsResponse:
    for key, val in payload.preferences.items():
        if key not in ALLOWED_PREF_KEYS:
            continue
        existing = db.execute(
            select(SystemSetting).where(
                SystemSetting.owner_id == current_user.id,
                SystemSetting.key == key,
            )
        ).scalar_one_or_none()
        if existing is None:
            db.add(SystemSetting(owner_id=current_user.id, key=key, value=str(val)[:120]))
        else:
            existing.value = str(val)[:120]

    db.commit()
    log_audit_event(
        db,
        owner_id=current_user.id,
        agent_id=None,
        event_type="permission_change",
        severity="info",
        decision="ALLOW",
        resource="system:settings",
        operation="update_settings",
        purpose="configuration",
        reason="Updated AgentGuard workspace security preferences.",
        metadata={"updated_keys": [k for k in payload.preferences if k in ALLOWED_PREF_KEYS]},
    )
    return get_system_settings(current_user=current_user, db=db)
