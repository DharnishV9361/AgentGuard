"""Sandboxed mock data sources and tool abstractions for AgentGuard.

All data is synthetic sample data only; no real personal accounts are connected.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class MockResourceMeta:
    resource_id: str
    resource_type: str
    category: str
    sensitivity: str
    title: str


class BaseMockTool:
    name: str
    resource_type: str

    def list_resources(self) -> List[MockResourceMeta]:
        raise NotImplementedError

    def get_metadata(self, resource_id: str) -> Optional[MockResourceMeta]:
        raise NotImplementedError

    def read_resource(self, resource_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError
