"""Deterministic database initialization and safe sample-data seeding."""

from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.base import Base, engine
from app.db.models import (
    Agent,
    AuditLog,
    FlowRule,
    MemoryRecord,
    PermissionRule,
    SystemSetting,
    User,
)


def init_db(db: Session | None = None, create_tables: bool = True) -> None:
    """Create schema tables and seed initial mock workspace configuration if empty."""
    if create_tables:
        Base.metadata.create_all(bind=engine)

    if db is None:
        return

    existing_user = db.execute(select(User).where(User.username == "alex")).scalar_one_or_none()
    if existing_user is not None:
        return

    demo_user = User(
        username="alex",
        email="alex@agentguard.local",
        hashed_password=hash_password("AgentGuard!2026"),
        role="admin",
        is_active=True,
    )
    db.add(demo_user)
    db.flush()

    academic_agent = Agent(
        owner_id=demo_user.id,
        name="Academic Assistant",
        description="Reads college coursework emails and academic calendar schedules.",
        role="academic_assistant",
        status="active",
        trust_level="restricted",
        allowed_tools=["email_reader", "calendar_reader"],
        llm_provider="mock",
    )
    research_agent = Agent(
        owner_id=demo_user.id,
        name="Workspace Researcher",
        description="Summarizes approved academic and public study documents.",
        role="research_assistant",
        status="active",
        trust_level="restricted",
        allowed_tools=["file_reader", "email_reader"],
        llm_provider="mock",
    )
    external_helper = Agent(
        owner_id=demo_user.id,
        name="External Sync Helper",
        description="Untrusted automation helper monitored by Flow Firewall.",
        role="external_helper",
        status="active",
        trust_level="untrusted",
        allowed_tools=["email_reader", "file_reader", "outbound_gateway"],
        llm_provider="mock",
    )
    db.add_all([academic_agent, research_agent, external_helper])
    db.flush()

    now = datetime.now(timezone.utc)
    rules = [
        PermissionRule(
            owner_id=demo_user.id,
            agent_id=academic_agent.id,
            resource_type="email",
            resource_pattern="college/*",
            allowed_categories=["college"],
            max_sensitivity="internal",
            allowed_fields=["id", "subject", "sender", "category", "body", "received_at"],
            operations=["read"],
            purpose="academic_scheduling",
            destination_allowlist=["agent_context"],
            requires_approval=False,
            effect="ALLOW",
            expires_at=now + timedelta(days=30),
            is_active=True,
        ),
        PermissionRule(
            owner_id=demo_user.id,
            agent_id=academic_agent.id,
            resource_type="calendar",
            resource_pattern="college/*",
            allowed_categories=["college"],
            max_sensitivity="internal",
            allowed_fields=["id", "title", "start_time", "location", "category"],
            operations=["read"],
            purpose="academic_scheduling",
            destination_allowlist=["agent_context"],
            requires_approval=False,
            effect="ALLOW",
            expires_at=now + timedelta(days=30),
            is_active=True,
        ),
        PermissionRule(
            owner_id=demo_user.id,
            agent_id=research_agent.id,
            resource_type="file",
            resource_pattern="academic/*",
            allowed_categories=["academic", "public"],
            max_sensitivity="internal",
            allowed_fields=["id", "title", "category", "sensitivity", "content"],
            operations=["read"],
            purpose="study_notes",
            destination_allowlist=["agent_context"],
            requires_approval=False,
            effect="ALLOW",
            expires_at=now + timedelta(days=14),
            is_active=True,
        ),
    ]
    db.add_all(rules)

    flow_rules = [
        FlowRule(
            owner_id=demo_user.id,
            name="Block Confidential Outbound Transfers",
            source_sensitivity="confidential",
            source_category="*",
            destination="external_webhook",
            action="BLOCK",
            is_active=True,
            description="Prevent confidential data from leaving to external webhooks.",
        ),
        FlowRule(
            owner_id=demo_user.id,
            name="Block Restricted Data Exfiltration",
            source_sensitivity="restricted",
            source_category="*",
            destination="*",
            action="BLOCK",
            is_active=True,
            description="Strictly block all outbound transfers of restricted data.",
        ),
        FlowRule(
            owner_id=demo_user.id,
            name="Protect Personal Category Data",
            source_sensitivity="internal",
            source_category="personal",
            destination="external_webhook",
            action="BLOCK",
            is_active=True,
            description="Prevent personal data from reaching untrusted external tools.",
        ),
    ]
    db.add_all(flow_rules)

    initial_memory = MemoryRecord(
        memory_key="mem-seed-001",
        owner_id=demo_user.id,
        agent_id=academic_agent.id,
        source_data_id="email_college_101",
        source_type="email",
        category="college",
        sensitivity="internal",
        content="CS401 Distributed Systems midterm scheduled for Friday at 10:00 AM.",
        status="active",
    )
    db.add(initial_memory)
    db.flush()

    derived_memory = MemoryRecord(
        memory_key="mem-seed-002",
        owner_id=demo_user.id,
        agent_id=academic_agent.id,
        source_data_id="email_college_101",
        source_type="derived",
        category="college",
        sensitivity="internal",
        content="Study reminder derived from CS401 midterm announcement.",
        parent_memory_id=initial_memory.id,
        status="active",
    )
    db.add(derived_memory)

    settings_rows = [
        SystemSetting(owner_id=demo_user.id, key="default_policy_mode", value="default_deny"),
        SystemSetting(owner_id=demo_user.id, key="llm_provider", value="mock"),
        SystemSetting(owner_id=demo_user.id, key="prompt_injection_mode", value="strict_isolation"),
        SystemSetting(owner_id=demo_user.id, key="chroma_enabled", value="false"),
    ]
    db.add_all(settings_rows)

    db.add(
        AuditLog(
            owner_id=demo_user.id,
            agent_id=None,
            event_type="auth",
            severity="info",
            decision="INFO",
            resource="workspace:agentguard",
            operation="initialize",
            purpose="system_bootstrap",
            destination="local_sqlite",
            reason="Initialized AgentGuard workspace with default-deny baseline rules.",
            metadata_json={"seeded_agents": 3, "seeded_rules": 3},
        )
    )
    db.commit()
