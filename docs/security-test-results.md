# AgentGuard Security Test Results

## Automated Test Suites

### Backend (`backend/.venv/Scripts/pytest.exe -v`)
- **Total:** 33 passed, 0 failed
- **Suites:**
  - `tests/test_health_and_auth.py` (4 passed): Health check, auth enforcement, login/dashboard, duplicate registration.
  - `tests/test_agents_and_permissions.py` (6 passed): Agent CRUD, Scenarios A/B/D/E, field-level filtering, `REQUIRE_APPROVAL` workflow.
  - `tests/test_security_modules_and_scenarios.py` (4 passed): Provenance & Flow Firewall, prompt injection taint blocking, selective forgetting, Scenarios A–H.
  - `tests/test_adversarial_security.py` (12 passed): Cross-user IDOR, path traversal, empty-list wildcard escalation, revoked agent reactivation, Flow Firewall spoof/case bypass, field-level secret stripping, subject/role-spoof injection, stale approval reuse, memory IDOR, audit immutability/redaction/date validation, JWT/rate-limiting, SQLi/malformed inputs.
  - `tests/test_hardening_and_all_modules.py` (7 passed): JWT `exp`/`typ` claims, security headers, cross-user `agent_id` IDOR in threats/memory, read-only tool `write`/`delete` denial, prefix-stripped taint bypass, inline/nested secret redaction, full 9-module integration flow.

### Frontend (`npm.cmd test`)
- **Total:** 2 passed, 0 failed (`src/App.test.jsx`)
- **Coverage:** Unauthenticated login screen rendering and authenticated navigation across all 9 modules (`Overview`, `AI Agents`, `Permissions`, `Data Provenance`, `Flow Firewall`, `Threat Detection`, `Memory Management`, `Audit Logs`, `Settings`).
