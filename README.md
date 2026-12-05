# ARES — Autonomous Risk & Enterprise Security

> **Defensive security platform, local-first, fail-closed.**
> AI agents propose. Humans approve. Everything is audited.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen)]()

**Created by Marcelo Sampaio ([@Sampaio12](https://github.com/Sampaio12))**

ARES is an intelligent platform for security analysis, investigation
and incident response — with a hard rule: **the AI never has
unrestricted freedom to act**. Every sensitive operation passes
through policy, single-use human authorisation, controlled
execution and a cryptographic audit trail.

## Why ARES is different

- **Local-first, offline by default** — Python standard library only.
  No cloud, no API key, no code leaves your machine.
- **Fail-closed** — if authorisation, integrity or validation
  fails, nothing executes.
- **No self-approval** — an agent can never approve its own
  operation or grant itself a permission.
- **Auditable** — every step is recorded in an HMAC-SHA256 chain.
  Tampering breaks the chain and blocks execution.

## Quick start

```bash
git clone https://github.com/Sampaio12/ares.git
cd ares
python -m unittest discover -s tests -v

# Scan a file (static analysis, no code is executed)
python -m ares scan examples/vulnerable.py

# Analyse an SSH log (defensive use only, your own systems)
python -m ares log --log examples/sample_auth.log --threshold 5

# End-to-end demo of the fail-closed flow
ARES_HMAC_KEY=demo-key python -m ares demo

# AI analysis (Ollama on localhost, or offline fallback if it is down)
python -m ares ai "Summarise the risks of hardcoded secrets"

# Persistent memory (SQLite by default; PostgreSQL only if configured)
python -m ares memory put fact python "Python 3.12"
python -m ares memory get fact python

# Decompose a goal into gated steps (approval flags included)
python -m ares plan "respond to incident" --target srv1

# Web Console (local only, http://127.0.0.1:8080)
python -m ares web

# Verify a persisted audit chain (tampered chains are refused)
python -m ares audit --verify ares-audit.jsonl
```

Set a real key for audit use (never commit it):

```bash
export ARES_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

## Architecture

See [docs/architecture.md](docs/architecture.md).

| Component | Responsibility |
|---|---|
| ARES Core | Central orchestration |
| Policy Engine | Rules and single-use authorisations |
| Audit Engine | HMAC-SHA256 chained audit trail (persistable to JSONL) |
| AI Engine | Ollama on localhost, with deterministic offline fallback |
| Memory | SQLite by default; PostgreSQL opt-in via `ARES_DATABASE_URL` |
| Planner | Goal decomposition into gated, approval-flagged steps |
| Agents | Security Analyst, Vulnerability Analyst, Threat Intel, Incident Response, Code Auditor, Coordinator |
| Security Scanner | Static analysis of Python code (15 rules) |
| Threat Intelligence | Log correlation, brute-force detection |
| Web Console | Local dashboard (stdlib only, 127.0.0.1, no external assets) |
| API / CLI | Local CLI + web API, no network exposure by default |

## Docker

```bash
cp .env.example .env   # set ARES_HMAC_KEY in .env (never commit it)
docker compose up --build   # console on http://127.0.0.1:8080
```

PostgreSQL is optional: the `db` service starts, but ARES keeps
using SQLite unless `ARES_DATABASE_URL` is set.

## Security

See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md).
To report a vulnerability, open a private security advisory —
do not publish exploit details in a public issue.

## Roadmap

- [x] **v0.1 — Foundation:** core, policy, audit, agents, scanner,
      intelligence, CLI, tests (incl. bypass tests), docs, CI
- [x] **v0.2 — AI Engine, Memory, Planner, Web Console, Data:**
      Ollama local integration with offline fallback, SQLite
      memory, planner, local web dashboard, optional PostgreSQL,
      full Docker deployment — 65 tests, all passing
- [ ] **v0.3 — Hardening & scale:** more scanner rules, richer
      threat-intel feeds (local files only), signed releases

## License

MIT — see [LICENSE](LICENSE).
