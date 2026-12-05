# ARES — Architecture (v0.2)

Autonomous Risk & Enterprise Security. Local-first, defensive,
fail-closed. Python standard library only in the core; PostgreSQL
is opt-in and needs a driver (psycopg) only when configured.

## Components

```
                 ┌─────────────────┐
                 │  CLI (api/cli)  │  Web Console (web/server, 127.0.0.1)
                 └───────┬─────────┘
                         ▼
              ┌──────────────────────┐
              │  Core Orchestrator   │  propose → approve → execute
              └──────┬───────┬───────┘
                     │       │
        ┌────────────▼─┐ ┌───▼────────────┐
        │ Policy Engine│ │  Audit Engine  │  HMAC-SHA256, persistable
        │ rules, single│ │  chained trail │  (save/load, tamper-refused)
        │ -use approval│ └────────────────┘
                     │
        ┌────────────┼───────────────────────┬───────────────┐
        ▼            ▼           ▼             ▼               ▼
   Agents      Scanner     Intelligence   AI Engine      Memory/Planner
   propose     static      log correlation Ollama local   SQLite default,
   only        analysis    brute-force    + offline       PostgreSQL opt-in
                                              fallback
```

## Flow

1. An agent **proposes** an operation. It never executes it.
2. The Policy Engine checks the action and risk. Sensitive
   actions and high/critical risk always need a human approval.
3. A human approves (never the requesting agent) — single-use,
   expiring authorisation.
4. The Orchestrator verifies audit-chain integrity, consumes
   the authorisation, executes, and records the result.
5. Any failure — policy, approval, expiry, reuse, tampering —
   refuses execution. **Fail-closed.**

## Agents (v0.2)

Security Analyst, Vulnerability Analyst, Threat Intel,
Incident Response, Code Auditor, Coordinator. All return
findings/proposals only.

## AI Engine (v0.2)

`ares/ai/engine.py` — Ollama on localhost only
(`http://127.0.0.1:11434`, model from `ARES_OLLAMA_MODEL`,
default `qwen2.5:1.5b`). Remote model endpoints are rejected.
If Ollama is down, unreachable, or returns an empty response,
the engine falls back to a deterministic keyword-based local
analysis and labels the result `provider: "fallback"`. The
engine only analyses text; it never executes anything.

## Memory & Planner (v0.2)

- Memory (`ares/memory/store.py`): SQLite file (`ARES_DB`,
  default `ares.db`), parameterised queries only, no pickle.
  Plans are stored as JSON text under kind `"plan"`.
- Planner (`ares/planner/planner.py`): decomposes a goal into
  ordered steps, each flagged `needs_approval` when the action
  is sensitive or the risk is high/critical. The planner never
  approves or executes anything.

## Web Console (v0.2)

`ares/web/server.py` — `ThreadingHTTPServer` on 127.0.0.1 only
(any other host is refused), no external assets, 1 MB body
limit, JSON validation, HTML escaping. Endpoints:
`GET /`, `/api/status`, `/api/audit`, `/api/pending`,
`/api/rules`, `/api/memory`; `POST /api/scan`, `/api/log`,
`/api/ai`, `/api/plan`, `/api/propose`, `/api/approve`,
`/api/execute`. Approvals/execution still go through the
Orchestrator and Policy Engine.

## Data (v0.2)

- Default: SQLite (`ares/memory/store.py`).
- Optional: PostgreSQL (`ares/db/store.py`), used only when
  `ARES_DATABASE_URL` is set and a driver (`psycopg`/`psycopg2`)
  is installed. Without a driver, `postgres_available()` is
  False and the platform keeps SQLite with a clear message.
- Docker: `Dockerfile` runs the Web Console as a non-root user
  with a healthcheck; `docker-compose.yml` adds an optional
  PostgreSQL 16 service (no published port by default) and
  persists data in named volumes.

## What is NOT in v0.2

A React frontend (the console is stdlib HTML/CSS/JS by design,
so it cannot break on a missing build step), external threat
feeds, and a full SAST engine — the scanner is pattern-based
(regex) and says so in the README.
