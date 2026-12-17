"""Optional ChromaDB vector store backend with safe in-process fallback."""

from typing import Optional
import uuid

from app.core.config import get_settings


class VectorStoreAdapter:
    """Manages optional vector embeddings for AgentGuard memory records."""

    def __init__(self) -> None:
        settings = get_settings()
        self.enabled = bool(settings.CHROMA_ENABLED)
        self._collection = None
        self._local_index: dict[str, str] = {}

        if self.enabled:
            try:
                import chromadb  # type: ignore

                client = chromadb.PersistentClient(path=settings.CHROMA_PERSIST_DIRECTORY)
                self._collection = client.get_or_create_collection("agentguard_memories")
            except Exception:
                # If chromadb package is not installed, fall back cleanly without crashing
                self.enabled = False

    def upsert_memory(self, memory_key: str, content: str, metadata: dict) -> Optional[str]:
        vector_id = f"vec-{memory_key}-{uuid.uuid4().hex[:6]}"
        if self.enabled and self._collection is not None:
            self._collection.upsert(ids=[vector_id], documents=[content], metadatas=[metadata])
            return vector_id
        # Track managed local vector entry key so deletion counts remain accurate and honest
        self._local_index[vector_id] = content
        return vector_id

    def delete_vector(self, vector_id: Optional[str]) -> int:
        if not vector_id:
            return 0
        if self.enabled and self._collection is not None:
            try:
                self._collection.delete(ids=[vector_id])
                return 1
            except Exception:
                return 0
        if vector_id in self._local_index:
            del self._local_index[vector_id]
            return 1
        return 0


vector_store = VectorStoreAdapter()
