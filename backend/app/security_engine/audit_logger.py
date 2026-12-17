"""Append-only redacted audit logger for AgentGuard."""

import re
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.db.models import AuditLog

REDACTED_KEYS = {"password", "hashed_password", "token", "access_token", "secret", "api_key"}
INLINE_SECRET_PATTERNS = [
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(password|secret|api_key|token)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
]


def redact_text(text: str) -> str:
    cleaned = text
    for pattern, repl in INLINE_SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        cleaned = redact_text(value)
        return cleaned[:237] + "..." if len(cleaned) > 240 else cleaned
    if isinstance(value, dict):
        return redact_metadata(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def redact_metadata(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strip secrets and truncate verbose document bodies before persisting audit metadata."""
    if not data:
        return {}
    cleaned: Dict[str, Any] = {}
    for key, value in data.items():
        lower_k = key.lower()
        if any(sensitive in lower_k for sensitive in REDACTED_KEYS):
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = _redact_value(value)
    return cleaned


def log_audit_event(
    db: Session,
    *,
    owner_id: Optional[int],
    agent_id: Optional[int],
    event_type: str,
    severity: str,
    decision: str,
    resource: str = "",
    operation: str = "",
    purpose: str = "",
    destination: str = "",
    reason: str,
    metadata: Optional[Dict[str, Any]] = None,
    commit: bool = True,
) -> AuditLog:
    entry = AuditLog(
        owner_id=owner_id,
        agent_id=agent_id,
        event_type=event_type,
        severity=severity,
        decision=decision,
        resource=resource[:255],
        operation=operation[:64],
        purpose=purpose[:255],
        destination=destination[:255],
        reason=redact_text(reason),
        metadata_json=redact_metadata(metadata),
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry
