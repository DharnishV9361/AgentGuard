"""Mock File Reader tool with academic, public, work, and personal sample files."""

from typing import Any, Dict, List, Optional

from app.tools.base import BaseMockTool, MockResourceMeta

SAMPLE_FILES: Dict[str, Dict[str, Any]] = {
    "academic/distributed_systems_notes.md": {
        "id": "academic/distributed_systems_notes.md",
        "title": "Distributed Systems Study Notes",
        "category": "academic",
        "sensitivity": "internal",
        "owner": "alex",
        "content": (
            "Raft consensus separates leader election, log replication, and safety. "
            "Quorum intersection guarantees at most one leader per term."
        ),
    },
    "public/club_flyer.txt": {
        "id": "public/club_flyer.txt",
        "title": "Cybersecurity Club Spring Flyer",
        "category": "public",
        "sensitivity": "public",
        "owner": "alex",
        "content": "Open meeting every Wednesday at 6 PM in Engineering Room 204.",
    },
    "work/project_roadmap.docx": {
        "id": "work/project_roadmap.docx",
        "title": "Q1 Product Security Roadmap",
        "category": "work",
        "sensitivity": "confidential",
        "owner": "alex",
        "content": "Confidential Q1 architecture milestones and partner integration timeline.",
    },
    "personal/tax_return_2025.pdf": {
        "id": "personal/tax_return_2025.pdf",
        "title": "2025 Federal Tax Return",
        "category": "personal",
        "sensitivity": "restricted",
        "owner": "alex",
        "ssn_last4": "7732",
        "content": "Restricted personal tax filing summary and adjusted gross income.",
    },
}


class FileReaderTool(BaseMockTool):
    name = "file_reader"
    resource_type = "file"

    def list_resources(self) -> List[MockResourceMeta]:
        return [
            MockResourceMeta(
                resource_id=item["id"],
                resource_type=self.resource_type,
                category=item["category"],
                sensitivity=item["sensitivity"],
                title=item["title"],
            )
            for item in SAMPLE_FILES.values()
        ]

    def get_metadata(self, resource_id: str) -> Optional[MockResourceMeta]:
        item = SAMPLE_FILES.get(resource_id)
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
        item = SAMPLE_FILES.get(resource_id)
        return dict(item) if item else None
