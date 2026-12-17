# AgentGuard

**Your AI. Your Data. Your Rules.**

AgentGuard is a full-stack AI Agent Security and Personal Data Privacy Framework that acts as a deterministic security and permission-control layer between personal AI agents and sensitive user data.

## Core Architecture

- **Backend**: Python, FastAPI, Pydantic v2, SQLAlchemy, SQLite, LangGraph (orchestration), optional ChromaDB memory vector store.
- **Frontend**: React, Vite, Tailwind CSS, Recharts, Lucide React (Cyan enterprise light theme).
- **Security Kernel**: Deterministic Policy Engine (RBAC/ABAC, default-deny), Data Provenance Tracker, Information Flow Firewall, Prompt Injection Guard, Selective Forgetting Engine, and Append-Only Redacted Audit Logger.

> **Security Invariant**: The AI model is never the final authority for security decisions. Every access request, outbound data transfer, and tool invocation is evaluated deterministically by the backend Security Kernel.

## Project Structure

```
agentguard/
├── .env.example
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API_CONTRACTS.md
│   └── SECURITY_BOUNDARIES.md
├── backend/
│   ├── pyproject.toml
│   ├── requirements.txt
│   ├── app/
│   └── tests/
└── frontend/
    ├── package.json
    └── src/
```

## Setup & Running Locally

### 1. Environment Configuration
Copy `.env.example` to `.env` in the `backend/` directory (or project root) and set a strong `SECRET_KEY`.

### 2. Backend Setup (FastAPI + SQLite)
The virtual environment (`backend\.venv`) and dependencies can be run directly without activating PowerShell scripts:
```powershell
cd backend
# Only needed on a fresh clone:
# python -m virtualenv .venv
# .\.venv\Scripts\pip.exe install -r requirements.txt

.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```

Run backend tests:
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

### 3. Frontend Setup (React + Vite)
Open a second terminal (use `npm.cmd` if PowerShell blocks `.ps1` scripts):
```powershell
cd frontend
# Only needed on a fresh clone:
# npm.cmd install

npm.cmd run dev
```

Open `http://localhost:5173` in your browser.

Run frontend tests:
```powershell
cd frontend
npm.cmd test
```

## Development Progress

- [x] Phase 1: Architecture, Folder Structure, DB Models, API Contracts, Security Boundaries, Design System, Dashboard Shell, and Full-Stack Connectivity
- [x] Module 1: Security Dashboard (live KPIs, Allowed vs Denied, Incident Trends, Data Access by Category, Agent Activity Over Time, Recent Activity)
- [x] Module 2: AI Agent Management & Mock Tools (`email_reader`, `file_reader`, `calendar_reader`, LangGraph orchestrator, `MockLLMProvider`)
- [x] Module 3: Intelligent Permission Engine (deterministic RBAC/ABAC, default-deny, field-level, purpose-bound, temporary expiration, approval queue, revocation)
- [x] Module 4: Data Provenance Tracker (structured nodes, edges, taint labels, SVG graph inspector)
- [x] Module 5: Information Flow Firewall (outbound gateway interception, sensitivity/category/taint rules)
- [x] Module 6: Prompt Injection Protection (deterministic rule scanner, untrusted content isolation)
- [x] Module 7: Selective Forgetting & Memory Management (cascade deletion/invalidation, optional ChromaDB backend, external erasure disclaimer)
- [x] Module 8: Audit Logs, Security Monitoring, Settings & Live Demonstration Scenarios A-H
