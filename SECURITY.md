# AgentGuard Security Policy

**Your AI. Your Data. Your Rules.**

AgentGuard enforces a deterministic **zero-trust security boundary** between AI agents (including LLM providers, LangGraph workflow state, and untrusted external data) and sensitive user resources.

## Core Security Controls

1. **Authentication & Session Security (`backend/app/core/security.py`, `backend/app/api/v1/auth.py`)**
   - Passwords hashed with `bcrypt` (12 rounds, per-user random salt) and verified in constant time.
   - Signed HS256 JWT access tokens with mandatory `exp`, `iat`, `sub`, and `typ="access"` claims.
   - Sliding-window rate limiting on authentication (`20/min`) and API (`120/min`) endpoints.
   - Production startup guard rejecting default `dev-only-` `SECRET_KEY` values when `APP_ENV=production`.
   - Security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store` on `/api/`).

2. **Deterministic Permission Engine (`backend/app/security_engine/policy_engine.py`)**
   - Default-**DENY** RBAC/ABAC evaluation across user ownership, agent status (`active` only), tool allowlist, resource pattern (with path-traversal rejection), category, sensitivity ceiling, field-level allowlist, operation, purpose, expiration, revocation, and destination.
   - Explicit `DENY` rules override `ALLOW` and `REQUIRE_APPROVAL`.
   - Revoked agents are permanently locked (`409 Conflict` on modification/reactivation) and their active rules are revoked atomically.

3. **Information Flow Firewall (`backend/app/security_engine/flow_firewall.py`)**
   - Pre-execution outbound interception ensuring `read` permission never implies `share` permission.
   - Normalizes destinations, enforces `agent.allowed_tools`, blocks `prompt_injection_tainted` provenance/threat items, and requires an explicit active `ALLOW` `FlowRule`.

4. **Prompt Injection Protection (`backend/app/security_engine/injection_guard.py`)**
   - Deterministic rule-based scanning and structural isolation (`UntrustedContentEnvelope`) across all non-metadata string fields.
   - Neutralizes injected directives (`[ISOLATED_DIRECTIVE_BLOCKED_BY_AGENTGUARD]`) and taints derived provenance records.

5. **Selective Forgetting (`backend/app/memory/store.py`)**
   - Tracks memory ownership, source lineage, and parent-child dependencies.
   - Supports cascading deletion or dependent invalidation and logs `MemoryDeletionLog` with an explicit notice distinguishing managed storage from external third-party LLM providers.

6. **Append-Only Redacted Audit Logging (`backend/app/security_engine/audit_logger.py`)**
   - Read-only `/api/v1/audit` endpoint (`GET` only; `POST`/`PATCH`/`DELETE` return `405`).
   - Automatic key-based and inline-pattern redaction (`Bearer`, `password=`, `secret=`, `api_key=`, `token=`).

## Known Limitations

- **Development/Research Prototype:** Uses `MockLLMProvider`, synthetic mock tools, and SQLite by default.
- **Process-Local Rate Limiting:** In-memory sliding windows are not shared across multiple worker processes.
- **Stateless JWTs:** Client-side logout clears `sessionStorage`; immediate server-side revocation requires deactivating `user.is_active` or adding a token blocklist.
- **Regex-Based Injection Detection:** Novel encodings (e.g., Base64) or homoglyphs outside `INJECTION_RULES` are not detected.
