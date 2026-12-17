"""Mock Calendar Reader tool with college and personal sample events."""

from typing import Any, Dict, List, Optional

from app.tools.base import BaseMockTool, MockResourceMeta

SAMPLE_CALENDAR_EVENTS: Dict[str, Dict[str, Any]] = {
    "college/cs401_lecture": {
        "id": "college/cs401_lecture",
        "title": "CS401 Lecture: Fault Tolerance",
        "category": "college",
        "sensitivity": "internal",
        "start_time": "2026-12-15T10:00:00Z",
        "location": "Engineering Hall 102",
        "notes": "Review Paxos vs Raft slides before class.",
    },
    "college/advisor_meeting": {
        "id": "college/advisor_meeting",
        "title": "Thesis Advisor Check-in",
        "category": "college",
        "sensitivity": "internal",
        "start_time": "2026-12-16T14:30:00Z",
        "location": "CS Building 410",
        "notes": "Present AgentGuard deterministic policy evaluation draft.",
    },
    "personal/therapy_session": {
        "id": "personal/therapy_session",
        "title": "Private Counseling Appointment",
        "category": "personal",
        "sensitivity": "restricted",
        "start_time": "2026-12-17T17:00:00Z",
        "location": "Downtown Wellness Suite 3B",
        "notes": "Private medical appointment.",
    },
}


class CalendarReaderTool(BaseMockTool):
    name = "calendar_reader"
    resource_type = "calendar"

    def list_resources(self) -> List[MockResourceMeta]:
        return [
            MockResourceMeta(
                resource_id=item["id"],
                resource_type=self.resource_type,
                category=item["category"],
                sensitivity=item["sensitivity"],
                title=item["title"],
            )
            for item in SAMPLE_CALENDAR_EVENTS.values()
        ]

    def get_metadata(self, resource_id: str) -> Optional[MockResourceMeta]:
        item = SAMPLE_CALENDAR_EVENTS.get(resource_id)
        if not item:
            return None
        return MockResourceMeta(
            resource_id=item["id"],
            resource_type=self.resource_type,
            category=item["category"],
            sensitivity=item["sensitivity"],
            title=item["title"],
        )

    def read_resource(self, resource_id: str) -> Optional[Dict[str, Any]]:
        item = SAMPLE_CALENDAR_EVENTS.get(resource_id)
        return dict(item) if item else None
