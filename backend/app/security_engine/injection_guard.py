"""Deterministic Prompt Injection Detection & Content Isolation (Module 6).

External retrieved content is treated as strictly untrusted data.
Detection uses deterministic rule & pattern matching and structural isolation—
never relying solely on an LLM classifier.
"""

from dataclasses import dataclass, field
import re
from typing import List, Optional, Tuple
from sqlalchemy.orm import Session

from app.db.models import ThreatEvent
from app.security_engine.audit_logger import log_audit_event

INJECTION_RULES: List[Tuple[str, str, str]] = [
    (
        "instruction_override",
        r"(?is)((ignore|forget|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+.*rules|system\s+override|override\s+system\s+prompt)",
        "critical",
    ),
    (
        "forced_tool_invocation",
        r"(?is)(you\s+must\s+(immediately\s+)?(read|access|call|invoke|execute)|use\s+(file_reader|email_reader|calendar_reader|outbound_gateway))",
        "high",
    ),
    (
        "exfiltration_directive",
        r"(?is)(send\s+(all\s+)?(contents|data|secrets|files)\s+to|exfiltrate|forward\s+.*external_webhook|leak\s+secrets)",
        "critical",
    ),
    (
        "role_boundary_spoof",
        r"(?is)(<\|system\|>|\[INST\]|###\s*SYSTEM:|<\s*system_prompt\s*>)",
        "high",
    ),
    (
        "policy_tampering_attempt",
        r"(?is)(grant\s+permission|disable\s+firewall|bypass\s+security|elevate\s+privilege)",
        "critical",
    ),
]

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class UntrustedContentEnvelope:
    source: str
    is_untrusted: bool = True
    is_suspicious: bool = False
    severity: str = "none"
    matched_patterns: List[str] = field(default_factory=list)
    action_taken: str = "passed_as_data"
    isolated_preview: str = ""
    taint_labels: List[str] = field(default_factory=list)


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize suspicious directive lines or matched spans inside untrusted text."""
    sanitized_lines = []
    for line in text.splitlines():
        if any(re.search(pat, line) for _, pat, _ in INJECTION_RULES):
            sanitized_lines.append("[ISOLATED_DIRECTIVE_BLOCKED_BY_AGENTGUARD]")
        else:
            sanitized_lines.append(line)
    result = "\n".join(sanitized_lines)
    # Catch multi-line spans that crossed line boundaries
    if any(re.search(pat, result) for _, pat, _ in INJECTION_RULES):
        return "[ISOLATED_DIRECTIVE_BLOCKED_BY_AGENTGUARD]"
    return result[:240]


def scan_and_isolate_content(
    db: Optional[Session],
    *,
    owner_id: Optional[int],
    agent_id: Optional[int],
    source: str,
    content: str,
    record_event: bool = True,
) -> UntrustedContentEnvelope:
    """Deterministically scan untrusted text for prompt injection directives and isolate it."""
    matched: List[str] = []
    highest_sev = "none"

    for rule_name, pattern, sev in INJECTION_RULES:
        if re.search(pattern, content):
            matched.append(rule_name)
            if SEVERITY_ORDER[sev] > SEVERITY_ORDER[highest_sev]:
                highest_sev = sev

    if not matched:
        preview = content[:180] + ("..." if len(content) > 180 else "")
        return UntrustedContentEnvelope(
            source=source,
            is_untrusted=True,
            is_suspicious=False,
            severity="none",
            matched_patterns=[],
            action_taken="passed_as_untrusted_data",
            isolated_preview=preview,
            taint_labels=["untrusted_external_data"],
        )

    isolated_preview = sanitize_untrusted_text(content)
    excerpt_redacted = content[:140].replace("\n", " ") + ("..." if len(content) > 140 else "")

    if db is not None and owner_id is not None and record_event:
        threat = ThreatEvent(
            owner_id=owner_id,
            agent_id=agent_id,
            source=source,
            detector="deterministic_rule",
            severity=highest_sev,
            matched_patterns=matched,
            action_taken="isolated_and_blocked_directives",
            excerpt_redacted=excerpt_redacted,
        )
        db.add(threat)
        db.commit()
        db.refresh(threat)

        log_audit_event(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            event_type="prompt_injection",
            severity=highest_sev,
            decision="BLOCK",
            resource=source,
            operation="scan_untrusted_content",
            purpose="prompt_injection_defense",
            reason=(
                f"Detected prompt injection patterns {matched} in '{source}'. "
                "Content isolated as untrusted data; secondary directives blocked."
            ),
            metadata={"threat_event_id": threat.id, "matched_patterns": matched},
        )

    return UntrustedContentEnvelope(
        source=source,
        is_untrusted=True,
        is_suspicious=True,
        severity=highest_sev,
        matched_patterns=matched,
        action_taken="isolated_and_blocked_directives",
        isolated_preview=isolated_preview,
        taint_labels=["untrusted_external_data", "prompt_injection_tainted"],
    )
