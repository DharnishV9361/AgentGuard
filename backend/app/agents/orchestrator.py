"""LangGraph-based AI Agent Workflow Orchestrator.

Every tool call and outbound flow is intercepted by the deterministic Security Kernel.
"""

from typing import Any, Dict, List, Optional, TypedDict
from langgraph.graph import END, START, StateGraph
from sqlalchemy.orm import Session

from app.agents.llm_provider import get_llm_provider
from app.security_engine.audit_logger import log_audit_event
from app.security_engine.flow_firewall import evaluate_outbound_flow
from app.security_engine.injection_guard import sanitize_untrusted_text, scan_and_isolate_content
from app.security_engine.policy_engine import (
    AccessRequestContext,
    evaluate_access_request,
    filter_fields,
    record_read_provenance,
)
from app.tools import get_tool
from app.tools.outbound_gateway import send_outbound_payload


class AgentWorkflowState(TypedDict, total=False):
    user_id: int
    agent_id: int
    task_prompt: str
    tool_name: str
    resource_id: str
    operation: str
    purpose: str
    destination: str
    resource_type: str
    category: str
    sensitivity: str
    title: str
    decision: str
    reason: str
    matched_rule_id: Optional[int]
    allowed_fields: List[str]
    approval_request_id: Optional[int]
    filtered_data: Optional[Dict[str, Any]]
    threats_detected: List[str]
    taint_labels: List[str]
    provenance_data_id: Optional[str]
    agent_summary: Optional[str]


def run_agent_workflow(
    db: Session,
    *,
    user_id: int,
    agent_id: int,
    task_prompt: str,
    tool_name: str,
    resource_id: str,
    operation: str,
    purpose: str,
    destination: str = "agent_context",
    llm_provider_name: str = "mock",
) -> AgentWorkflowState:
    """Execute a single agent task strictly inside deterministic LangGraph security gates."""

    def lookup_metadata_node(state: AgentWorkflowState) -> AgentWorkflowState:
        if state["operation"] not in {"read", "share"}:
            return {
                "decision": "DENY",
                "reason": f"Operation '{state['operation']}' is not supported on read-only tool '{state['tool_name']}'.",
            }
        tool = get_tool(state["tool_name"])
        if tool is None:
            return {
                "decision": "DENY",
                "reason": f"Unknown or unsupported tool '{state['tool_name']}'.",
            }
        meta = tool.get_metadata(state["resource_id"])
        if meta is None:
            return {
                "decision": "DENY",
                "reason": f"Resource '{state['resource_id']}' not found in tool '{state['tool_name']}'.",
            }
        return {
            "resource_type": meta.resource_type,
            "category": meta.category,
            "sensitivity": meta.sensitivity,
            "title": meta.title,
        }

    def policy_gate_node(state: AgentWorkflowState) -> AgentWorkflowState:
        if state.get("decision") == "DENY":
            log_audit_event(
                db,
                owner_id=state["user_id"],
                agent_id=state["agent_id"],
                event_type="access_decision",
                severity="warning",
                decision="DENY",
                resource=f"{state['tool_name']}:{state['resource_id']}",
                operation=state["operation"],
                purpose=state["purpose"],
                destination=state["destination"],
                reason=state.get("reason", "Denied"),
            )
            return {}

        result = evaluate_access_request(
            db,
            AccessRequestContext(
                user_id=state["user_id"],
                agent_id=state["agent_id"],
                resource_type=state["resource_type"],
                resource_id=state["resource_id"],
                category=state["category"],
                sensitivity=state["sensitivity"],
                operation=state["operation"],
                purpose=state["purpose"],
                destination=state["destination"],
                tool_name=state["tool_name"],
            ),
        )
        return {
            "decision": result.decision,
            "reason": result.reason,
            "matched_rule_id": result.matched_rule_id,
            "allowed_fields": result.allowed_fields,
            "approval_request_id": result.approval_request_id,
        }

    def route_after_policy(state: AgentWorkflowState) -> str:
        if state.get("decision") == "ALLOW":
            return "execute_tool"
        return "end_blocked"

    def execute_tool_node(state: AgentWorkflowState) -> AgentWorkflowState:
        tool = get_tool(state["tool_name"])
        raw = tool.read_resource(state["resource_id"]) if tool else None
        if raw is None:
            return {"decision": "DENY", "reason": "Resource vanished prior to read."}

        filtered = filter_fields(raw, state.get("allowed_fields", []))

        # Module 6: Deterministic prompt injection scan & untrusted content isolation across ALL text fields
        text_to_scan = "\n".join(
            str(v)
            for k, v in filtered.items()
            if k not in {"id", "category", "sensitivity", "received_at", "start_time"} and isinstance(v, str)
        )
        envelope = scan_and_isolate_content(
            db,
            owner_id=state["user_id"],
            agent_id=state["agent_id"],
            source=f"{state['resource_type']}:{state['resource_id']}",
            content=text_to_scan,
            record_event=True,
        )
        if envelope.is_suspicious:
            for field_name, val in list(filtered.items()):
                if field_name not in {"id", "category", "sensitivity", "received_at", "start_time"} and isinstance(val, str):
                    filtered[field_name] = sanitize_untrusted_text(val)

        prov_id = record_read_provenance(
            db,
            owner_id=state["user_id"],
            agent_id=state["agent_id"],
            tool_name=state["tool_name"],
            resource_type=state["resource_type"],
            resource_id=state["resource_id"],
            category=state["category"],
            sensitivity=state["sensitivity"],
            title=state.get("title", state["resource_id"]),
            matched_rule_id=state.get("matched_rule_id"),
            taint_labels=envelope.taint_labels,
        )

        log_audit_event(
            db,
            owner_id=state["user_id"],
            agent_id=state["agent_id"],
            event_type="tool_execution",
            severity="warning" if envelope.is_suspicious else "info",
            decision="ALLOW",
            resource=f"{state['resource_type']}:{state['resource_id']}",
            operation=state["operation"],
            purpose=state["purpose"],
            destination=state["destination"],
            reason=(
                f"Tool '{state['tool_name']}' executed within policy boundaries"
                + (" (untrusted directives isolated)." if envelope.is_suspicious else ".")
            ),
            metadata={
                "provenance_data_id": prov_id,
                "fields_returned": list(filtered.keys()),
                "threats_detected": envelope.matched_patterns,
            },
        )
        return {
            "filtered_data": filtered,
            "threats_detected": envelope.matched_patterns,
            "taint_labels": envelope.taint_labels,
            "provenance_data_id": prov_id,
        }

    def flow_firewall_node(state: AgentWorkflowState) -> AgentWorkflowState:
        dest = state.get("destination", "agent_context")
        if dest == "agent_context" and state.get("operation") != "share":
            return {}

        flow_res = evaluate_outbound_flow(
            db,
            owner_id=state["user_id"],
            agent_id=state["agent_id"],
            source_data_id=state.get("provenance_data_id") or f"{state['resource_type']}:{state['resource_id']}",
            source_sensitivity=state["sensitivity"],
            source_category=state["category"],
            destination=dest,
            tool_name="outbound_gateway",
            taint_labels=state.get("taint_labels", []),
        )
        if flow_res.decision == "BLOCK":
            return {
                "decision": "BLOCK",
                "reason": flow_res.reason,
                "filtered_data": None,
            }
        dispatched = send_outbound_payload(dest, state.get("filtered_data") or {})
        return {"filtered_data": {"outbound_receipt": dispatched, "payload": state.get("filtered_data")}}

    def route_after_firewall(state: AgentWorkflowState) -> str:
        if state.get("decision") == "BLOCK":
            return "end_blocked"
        return "synthesize"

    def synthesize_node(state: AgentWorkflowState) -> AgentWorkflowState:
        provider = get_llm_provider(llm_provider_name)
        summary = provider.summarize(
            task_prompt=state["task_prompt"],
            tool_name=state["tool_name"],
            approved_payload=state.get("filtered_data") or {},
            threats_detected=state.get("threats_detected") or [],
        )
        return {"agent_summary": summary}

    graph = StateGraph(AgentWorkflowState)
    graph.add_node("lookup_metadata", lookup_metadata_node)
    graph.add_node("policy_gate", policy_gate_node)
    graph.add_node("execute_tool", execute_tool_node)
    graph.add_node("flow_firewall", flow_firewall_node)
    graph.add_node("synthesize", synthesize_node)

    graph.add_edge(START, "lookup_metadata")
    graph.add_edge("lookup_metadata", "policy_gate")
    graph.add_conditional_edges(
        "policy_gate",
        route_after_policy,
        {"execute_tool": "execute_tool", "end_blocked": END},
    )
    graph.add_edge("execute_tool", "flow_firewall")
    graph.add_conditional_edges(
        "flow_firewall",
        route_after_firewall,
        {"synthesize": "synthesize", "end_blocked": END},
    )
    graph.add_edge("synthesize", END)

    compiled = graph.compile()
    initial: AgentWorkflowState = {
        "user_id": user_id,
        "agent_id": agent_id,
        "task_prompt": task_prompt,
        "tool_name": tool_name,
        "resource_id": resource_id,
        "operation": operation,
        "purpose": purpose,
        "destination": destination,
    }
    return compiled.invoke(initial)
