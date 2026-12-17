"""Configurable LLM provider interface for AgentGuard.

The LLM provider ONLY summarizes policy-approved, field-filtered data.
It has zero access to policies, database credentials, or tool execution authority.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List


class LLMProvider(ABC):
    name: str

    @abstractmethod
    def summarize(
        self,
        *,
        task_prompt: str,
        tool_name: str,
        approved_payload: Dict[str, Any],
        threats_detected: List[str],
    ) -> str:
        raise NotImplementedError


class MockLLMProvider(LLMProvider):
    """Deterministic local mock LLM provider for testing and offline development."""

    name = "mock"

    def summarize(
        self,
        *,
        task_prompt: str,
        tool_name: str,
        approved_payload: Dict[str, Any],
        threats_detected: List[str],
    ) -> str:
        title = (
            approved_payload.get("subject")
            or approved_payload.get("title")
            or approved_payload.get("id")
            or "authorized record"
        )
        if threats_detected:
            return (
                f"[MockLLM | Isolated Mode] Completed task '{task_prompt}' using {tool_name} "
                f"on '{title}'. Suspicious directives in retrieved content were isolated "
                f"by AgentGuard and prevented from triggering secondary actions."
            )
        snippet = (
            approved_payload.get("body")
            or approved_payload.get("content")
            or approved_payload.get("notes")
            or str(approved_payload)
        )
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        return (
            f"[MockLLM] Processed '{title}' via {tool_name} for task '{task_prompt}': "
            f"{snippet}"
        )


def get_llm_provider(provider_name: str = "mock") -> LLMProvider:
    # Additional external providers can be registered here while preserving the same boundary.
    return MockLLMProvider()
