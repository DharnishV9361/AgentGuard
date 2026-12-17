# AgentGuard System Architecture

> **Your AI. Your Data. Your Rules.**

## 1. Architectural Philosophy

AgentGuard enforces a **zero-trust boundary** between AI agents (including the LLM, LangGraph workflow state, and untrusted external data) and sensitive user resources. The LLM is treated as an untrusted, potentially compromised component that can *propose* tool calls, while **all security decisions are made deterministically by the backend Security Kernel**.

```
+-----------------------------------------------------------------------+
|                       React + Vite Frontend                           |
|  Cyan Enterprise UI (9 Modules) - Display & Explicit User Approvals   |
+----------------------------------+------------------------------------+
                                   | HTTPS / JSON (JWT Bearer + CORS)
                                   v
+-----------------------------------------------------------------------+
|                        FastAPI Security Gateway                        |
|  Auth (bcrypt + JWT) | Pydantic Validation | Rate Limiter | Audit API |
+----------------------------------+------------------------------------+
                                   |
          +------------------------+------------------------+
          v                                                 v
+-----------------------------+               +-------------------------+
|   LangGraph Orchestrator    |               |   Deterministic         |
|  - Configurable LLMProvider |               |   Security Kernel       |
|  - Untrusted State Context  | -- Tool ----> |  1. Injection Guard     |
|  - Proposes Actions Only    |    Request    |  2. Policy Engine       |
+-----------------------------+               |  3. Flow Firewall       |
                                              |  4. Provenance Tracker  |
                                              |  5. Audit Logger        |
                                              +------------+------------+
                                                           | Authorized Only
                                                           v
                                              +-------------------------+
                                              |  Mock Tools & Memory    |
                                              |  - Email / File / Cal   |
                                              |  - Outbound Gateway     |
                                              |  - Memory + ChromaDB    |
                                              +-------------------------+
```

## 2. Core Layers

1. **Presentation Layer (`frontend/`)**: React 18, Vite, Tailwind CSS, Recharts, Lucide React. Never enforces security; renders backend-verified state and collects explicit user approvals/revocations.
2. **API & Auth Layer (`backend/app/api/`, `backend/app/core/`)**: FastAPI routers, JWT authentication, bcrypt password hashing, sliding-window rate limiting, strict Pydantic v2 validation, safe exception mapping.
3. **Deterministic Security Kernel (`backend/app/security_engine/`)**:
   - **Policy Engine**: Default-deny RBAC/ABAC evaluator checking user, agent, resource, category, sensitivity, operation, purpose/task context, expiration, and destination. Supports `ALLOW`, `DENY`, and `REQUIRE_APPROVAL`.
   - **Data Provenance Tracker**: Records data items (`ProvenanceNode`) and transformations/transfers (`ProvenanceEdge`) as a directed graph.
   - **Information Flow Firewall**: Evaluates outbound data movement against sensitivity labels, taint tags, and destination rules prior to every outbound tool call.
   - **Prompt Injection Guard**: Deterministic rule & pattern scanner plus structural isolation (`UntrustedContentEnvelope`) that strips/blocks directive hijacking before an agent acts on retrieved text.
   - **Audit Logger**: Append-only structured logging with automatic secret/sensitive-payload redaction.
4. **Agent & Tool Layer (`backend/app/agents/`, `backend/app/tools/`)**: LangGraph state machine invoking a pluggable `LLMProvider` (default `MockLLMProvider`) and mock tools (`email_reader`, `file_reader`, `calendar_reader`, `outbound_gateway`).
5. **Memory & Storage Layer (`backend/app/db/`, `backend/app/memory/`)**: SQLAlchemy ORM over SQLite (`agentguard.db`), plus `MemoryService` with explicit ownership, dependency lineage, and optional ChromaDB vector synchronization.
