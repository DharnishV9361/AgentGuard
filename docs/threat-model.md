# AgentGuard Threat Model

## Assets
1. **User Credentials & JWTs:** `User.hashed_password`, `SECRET_KEY`, bearer tokens.
2. **Sensitive Personal Data:** Mock emails, files, and calendar events (`public`, `internal`, `confidential`, `restricted`).
3. **Security Policies & Audit Trail:** `PermissionRule`, `FlowRule`, `ApprovalRequest`, `AuditLog`.
4. **Managed Memory & Provenance:** `MemoryRecord`, `ProvenanceNode`, `ProvenanceEdge`.

## Trust Boundaries
- **Boundary 1 (Client ↔ FastAPI):** Untrusted HTTP inputs; enforced by JWT auth, Pydantic v2 validation, CORS, and rate limiting.
- **Boundary 2 (External Data ↔ LangGraph):** Untrusted text from emails/files; enforced by `InjectionGuard` and taint labeling.
- **Boundary 3 (AI Agent ↔ Tools/Outbound):** Semi-trusted agent proposals; enforced by `PolicyEngine` (default-deny) and `FlowFirewall`.

## Threats & Mitigations
| Threat | Mitigation |
| :--- | :--- |
| Unauthorized API / IDOR access | JWT required on all protected routes; `owner_id == current_user.id` enforced on every query. |
| Privilege escalation / wildcard abuse | Explicit non-empty scopes required; `revoked` agents permanently locked; explicit `DENY` takes precedence. |
| Prompt injection & indirect tool hijacking | Deterministic `INJECTION_RULES` + `sanitize_untrusted_text()` + `prompt_injection_tainted` flow blocking. |
| Data exfiltration via outbound tools | `FlowFirewall` intercepts all outbound transfers; `read != share`; tainted items blocked. |
| Audit log tampering / secret leakage | `/audit` exposes `GET` only; `redact_metadata()` and `redact_text()` strip credentials. |
