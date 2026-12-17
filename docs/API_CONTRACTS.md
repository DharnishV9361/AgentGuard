# AgentGuard Backend API Contracts (v1)

Base Prefix: `/api/v1`  
Authentication: `Authorization: Bearer <jwt_token>` (required on all endpoints except `/health`, `/auth/login`, `/auth/register`).

## 1. Health & Auth
- `GET /health` -> `{ status, app_name, version, database, timestamp }`
- `POST /auth/register` -> `{ username, email, password }` -> `UserResponse`
- `POST /auth/login` -> `{ username, password }` -> `{ access_token, token_type, user }`
- `GET /auth/me` -> `UserResponse`

## 2. Dashboard (Module 1)
- `GET /dashboard/summary` -> `{ total_agents, active_agents, active_permissions, blocked_actions, total_data_access_events, pending_approvals, security_alerts, allowed_vs_denied, access_by_category, activity_over_time, incident_trends, recent_activity }`

## 3. AI Agents (Module 2)
- `GET /agents` -> `AgentResponse[]`
- `POST /agents` -> `{ name, description, role, allowed_tools, trust_level }` -> `AgentResponse`
- `GET /agents/{agent_id}` -> `AgentDetailResponse`
- `PATCH /agents/{agent_id}` -> `{ status?, allowed_tools?, description? }` -> `AgentResponse`
- `POST /agents/{agent_id}/revoke` -> revokes all active permissions & deactivates agent
- `POST /agents/{agent_id}/execute` -> `{ task_prompt, tool_name, resource_id, operation, purpose, destination? }` -> `ExecutionResult`

## 4. Permission Engine (Module 3)
- `GET /permissions` -> `PermissionRuleResponse[]`
- `POST /permissions` -> `{ agent_id, resource_type, resource_pattern, allowed_categories, max_sensitivity, allowed_fields, operations, purpose, destination_allowlist, requires_approval, expires_at }` -> `PermissionRuleResponse`
- `POST /permissions/{rule_id}/revoke` -> revokes permission rule
- `POST /permissions/evaluate` -> dry-run / live deterministic evaluation trace
- `GET /approvals` -> pending `ApprovalRequestResponse[]`
- `POST /approvals/{approval_id}/decide` -> `{ decision: "approve" | "deny", reason }`

## 5. Data Provenance (Module 4)
- `GET /provenance/graph` -> `{ nodes: ProvenanceNode[], edges: ProvenanceEdge[] }`
- `GET /provenance/items/{data_id}` -> detailed lineage & access history

## 6. Information Flow Firewall (Module 5)
- `GET /firewall/rules` -> `FlowRuleResponse[]`
- `POST /firewall/rules` -> create flow rule
- `GET /firewall/events` -> intercepted/blocked/allowed outbound transfer events
- `POST /firewall/evaluate` -> test/execute outbound transfer evaluation

## 7. Prompt Injection Protection (Module 6)
- `GET /threats` -> `ThreatEventResponse[]`
- `POST /threats/scan` -> deterministic scan of untrusted text

## 8. Memory Management (Module 7)
- `GET /memory` -> `MemoryRecordResponse[]` (supports `?q=` search)
- `POST /memory` -> create tracked memory with source & dependencies
- `DELETE /memory/{memory_id}?cascade=true` -> selective forgetting + dependency invalidation
- `GET /memory/deletions` -> `MemoryDeletionLogResponse[]`

## 9. Audit Logs (Module 8)
- `GET /audit` -> filterable (`start_date`, `end_date`, `agent_id`, `event_type`, `severity`, `decision`) paginated `AuditLogResponse[]`

## 10. Demonstration Scenarios & Settings
- `GET /scenarios` -> list scenarios A-H
- `POST /scenarios/{scenario_key}/run` -> execute real backend workflow for scenario A-H and return real engine trace
- `GET /settings` & `PATCH /settings` -> security & LLM provider configuration (read-only masked secrets)
