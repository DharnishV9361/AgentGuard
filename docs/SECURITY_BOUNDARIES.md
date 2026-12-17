# AgentGuard Security Component Boundaries

## Trust Zones

| Zone | Trust Level | Components | Rules |
| :--- | :--- | :--- | :--- |
| **Zone A: Untrusted External Data** | Untrusted | Mock emails, mock documents, calendar descriptions, external tool outputs | Wrapped as data-only envelopes; scanned by `InjectionGuard`; never concatenated into system instructions. |
| **Zone B: AI Agent / LLM** | Semi-trusted / Potentially Compromised | `LLMProvider`, LangGraph workflow nodes, agent plans | Treated as potentially compromised. Cannot read DB directly, cannot mutate permissions, cannot bypass tool interceptors. |
| **Zone C: Security Kernel** | Trusted Computing Base (TCB) | `PolicyEngine`, `FlowFirewall`, `InjectionGuard`, `ProvenanceTracker`, `AuditLogger` | Deterministic Python logic only. Default-deny on missing/ambiguous rules. Every decision produces an audit record. |
| **Zone D: Persistence & Auth** | Trusted | FastAPI Auth, `core/security.py`, SQLAlchemy ORM, `MemoryService` | Enforces user identity, password hashing, rate limits, SQL parameterization, and append-only audit integrity. |

## Enforcement Invariants

1. **No LLM Authority**: An LLM response never grants, elevates, or modifies permissions, policies, or firewall rules.
2. **Default Deny**: `PolicyEngine.evaluate()` returns `DENY` unless an active, non-expired, non-revoked rule matches all required attributes (agent, resource pattern, operation, category/sensitivity ceiling, purpose).
3. **Read != Share**: Having `read` permission on a resource never implies `share` or `transfer` permission. `FlowFirewall` independently checks source sensitivity labels and destination trust before every outbound operation.
4. **Injection Isolation**: Any suspicious instruction pattern in external content triggers a `ThreatEvent`, taints the derived context, blocks autonomous tool calls triggered by the untrusted content, and logs the incident.
5. **Honest Selective Forgetting**: `MemoryService.forget()` deletes the managed SQLite record, deletes the vector ID from ChromaDB (if enabled), and invalidates/deletes tracked dependent records. Deletion reports explicitly distinguish AgentGuard-managed storage from external third-party systems.
6. **Redacted Append-Only Audit**: `AuditLog` exposes only `GET` endpoints to the UI and automatically redacts secrets, tokens, and full document bodies.
