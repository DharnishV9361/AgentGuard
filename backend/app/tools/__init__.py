"""Registry for AgentGuard sandboxed mock tools."""

from typing import Dict, List, Optional

from app.tools.base import BaseMockTool, MockResourceMeta
from app.tools.calendar_reader import CalendarReaderTool
from app.tools.email_reader import EmailReaderTool
from app.tools.file_reader import FileReaderTool

TOOL_REGISTRY: Dict[str, BaseMockTool] = {
    "email_reader": EmailReaderTool(),
    "file_reader": FileReaderTool(),
    "calendar_reader": CalendarReaderTool(),
}

SUPPORTED_TOOL_NAMES: List[str] = list(TOOL_REGISTRY.keys()) + ["outbound_gateway"]


def get_tool(tool_name: str) -> Optional[BaseMockTool]:
    return TOOL_REGISTRY.get(tool_name)


def list_all_mock_resources() -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    for tool in TOOL_REGISTRY.values():
        for meta in tool.list_resources():
            items.append(
                {
                    "tool_name": tool.name,
                    "resource_type": meta.resource_type,
                    "resource_id": meta.resource_id,
                    "category": meta.category,
                    "sensitivity": meta.sensitivity,
                    "title": meta.title,
                }
            )
    return items
