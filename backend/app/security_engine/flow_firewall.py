"""Information Flow Firewall (Module 5).

Deterministically enforces outbound data-movement rules prior to any external tool call.
Read permission NEVER implies share/transfer permission.
"""

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Agent, FlowEvent, FlowRule, ProvenanceNode, ThreatEvent
from app.security_engine.audit_logger import log_audit_event
from app.security_engine.policy_engine import SENSITIVITY_RANK
from app.security_engine.provenance import record_transfer_provenance


@dataclass
class FlowDecision:
    decision: str  # ALLOW | BLOCK
    reason: str
    matched_rule_id: Optional[int] = None
    event_id: Optional[int] = None


def evaluate_outbound_flow(
    db: Session,
    *,
    owner_id: int,
    agent_id: int,
    source_data_id: str,
    source_sensitivity: str,
    source_category: str,
    destination: str,
    tool_name: str = "outbound_gateway",
    taint_labels: Optional[List[str]] = None,
) -> FlowDecision:
    """Evaluate an outbound data transfer against FlowRules, taint labels, and sensitivity policies."""
    dest_norm = destination.strip().lower()
    if not dest_norm or ".." in dest_norm or any(c.isspace() for c in dest_norm):
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm or "(empty)",
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=None,
            reason="Outbound transfer blocked: malformed or unsafe destination identifier.",
            taint_labels=taint_labels,
        )

    agent = db.execute(
        select(Agent).where(Agent.id == agent_id, Agent.owner_id == owner_id)
    ).scalar_one_or_none()
    if agent is None or agent.status != "active":
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm,
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=None,
            reason="Outbound transfer blocked: agent is missing or not active.",
            taint_labels=taint_labels,
        )

    if tool_name not in (agent.allowed_tools or []):
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent.id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm,
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=None,
            reason=f"Outbound transfer blocked: tool '{tool_name}' is not enabled for agent '{agent.name}'.",
            taint_labels=taint_labels,
        )

    # Check if provenance node (or canonical prefixed source) or ThreatEvent carries prompt injection taint
    candidate_ids = {
        source_data_id,
        f"email:{source_data_id}",
        f"file:{source_data_id}",
        f"calendar:{source_data_id}",
    }
    prov_nodes = db.execute(
        select(ProvenanceNode).where(
            ProvenanceNode.owner_id == owner_id,
            ProvenanceNode.data_id.in_(candidate_ids),
        )
    ).scalars().all()
    combined_taints = set(taint_labels or [])
    for pn in prov_nodes:
        if pn.taint_labels:
            combined_taints.update(pn.taint_labels)

    threat_match = db.execute(
        select(ThreatEvent).where(
            ThreatEvent.owner_id == owner_id,
            ThreatEvent.source.in_(candidate_ids),
        )
    ).scalars().first()
    if threat_match is not None:
        combined_taints.add("prompt_injection_tainted")

    if "prompt_injection_tainted" in combined_taints:
        reason = (
            f"Flow Firewall BLOCKED outbound transfer to '{dest_norm}': source '{source_data_id}' "
            "is tainted by untrusted prompt injection directives."
        )
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm,
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=None,
            reason=reason,
            taint_labels=list(combined_taints),
        )

    rules = db.execute(
        select(FlowRule).where(
            FlowRule.owner_id == owner_id,
            FlowRule.is_active.is_(True),
        )
    ).scalars().all()

    req_rank = SENSITIVITY_RANK.get(source_sensitivity, 99)
    matching_blocks: List[FlowRule] = []
    matching_allows: List[FlowRule] = []

    for rule in rules:
        cat_ok = rule.source_category == "*" or rule.source_category == source_category
        dest_ok = fnmatchcase(dest_norm, rule.destination.strip().lower())
        rule_rank = SENSITIVITY_RANK.get(rule.source_sensitivity, 0)
        if rule.action in {"BLOCK", "REQUIRE_APPROVAL"}:
            sens_ok = rule.source_sensitivity == "*" or req_rank >= rule_rank
            if cat_ok and dest_ok and sens_ok:
                matching_blocks.append(rule)
        elif rule.action == "ALLOW":
            sens_ok = rule.source_sensitivity == "*" or req_rank <= rule_rank
            if cat_ok and dest_ok and sens_ok:
                matching_allows.append(rule)

    if matching_blocks:
        rule = matching_blocks[0]
        reason = (
            f"Blocked by Flow Rule #{rule.id} ('{rule.name}'): {source_sensitivity} "
            f"{source_category} data cannot flow to '{dest_norm}'."
        )
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm,
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=rule.id,
            reason=reason,
            taint_labels=list(combined_taints),
        )

    # All outbound gateway transfers require an explicit active ALLOW FlowRule (default-deny for outbound)
    if req_rank >= SENSITIVITY_RANK["confidential"] or source_category == "personal":
        if not matching_allows:
            reason = (
                f"Default Flow Firewall BLOCK: {source_sensitivity} ({source_category}) data "
                f"requires explicit flow authorization before sharing to '{dest_norm}'."
            )
            return _record_flow(
                db,
                owner_id=owner_id,
                agent_id=agent_id,
                source_data_id=source_data_id,
                source_sensitivity=source_sensitivity,
                source_category=source_category,
                destination=dest_norm,
                tool_name=tool_name,
                decision="BLOCK",
                matched_rule_id=None,
                reason=reason,
                taint_labels=list(combined_taints),
            )

    if not matching_allows:
        reason = (
            f"Default Flow Firewall BLOCK: no active ALLOW flow rule permits outbound "
            f"transfer to '{dest_norm}'."
        )
        return _record_flow(
            db,
            owner_id=owner_id,
            agent_id=agent_id,
            source_data_id=source_data_id,
            source_sensitivity=source_sensitivity,
            source_category=source_category,
            destination=dest_norm,
            tool_name=tool_name,
            decision="BLOCK",
            matched_rule_id=None,
            reason=reason,
            taint_labels=list(combined_taints),
        )

    matched_id = matching_allows[0].id
    reason = f"Flow Firewall permitted transfer of '{source_data_id}' to '{dest_norm}'."
    return _record_flow(
        db,
        owner_id=owner_id,
        agent_id=agent_id,
        source_data_id=source_data_id,
        source_sensitivity=source_sensitivity,
        source_category=source_category,
        destination=dest_norm,
        tool_name=tool_name,
        decision="ALLOW",
        matched_rule_id=matched_id,
        reason=reason,
        taint_labels=list(combined_taints),
    )


def _record_flow(
    db: Session,
    *,
    owner_id: int,
    agent_id: int,
    source_data_id: str,
    source_sensitivity: str,
    source_category: str,
    destination: str,
    tool_name: str,
    decision: str,
    matched_rule_id: Optional[int],
    reason: str,
    taint_labels: Optional[List[str]],
) -> FlowDecision:
    event = FlowEvent(
        owner_id=owner_id,
        agent_id=agent_id,
        source_data_id=source_data_id,
        source_sensitivity=source_sensitivity,
        source_category=source_category,
        destination=destination,
        tool_name=tool_name,
        decision=decision,
        matched_rule_id=matched_rule_id,
        reason=reason,
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    record_transfer_provenance(
        db,
        owner_id=owner_id,
        agent_id=agent_id,
        source_data_id=source_data_id,
        category=source_category,
        sensitivity=source_sensitivity,
        tool_name=tool_name,
        destination=destination,
        decision=decision,
        taint_labels=taint_labels,
    )

    log_audit_event(
        db,
        owner_id=owner_id,
        agent_id=agent_id,
        event_type="flow_block" if decision == "BLOCK" else "data_transfer",
        severity="high" if decision == "BLOCK" else "info",
        decision=decision,
        resource=source_data_id,
        operation="outbound_transfer",
        purpose="information_flow_check",
        destination=destination,
        reason=reason,
        metadata={"matched_rule_id": matched_rule_id, "flow_event_id": event.id},
    )

    return FlowDecision(
        decision=decision,
        reason=reason,
        matched_rule_id=matched_rule_id,
        event_id=event.id,
    )
