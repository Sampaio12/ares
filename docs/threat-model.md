# ARES — Threat Model (v0.1)

## Assets

- Authorisations (single-use, expiring)
- Audit trail (HMAC chain)
- HMAC key (runtime environment only)
- Scanned code and logs (local files, analysed read-only)

## Actors

- **Human operator** — the only approver.
- **Agents** — untrusted proposers. They may be wrong or
  manipulated; they are never trusted to execute.
- **Attacker** — may try to forge operations, reuse
  authorisations, tamper with the audit trail, or trick an
  agent into proposing a harmful action.

## Assumptions

- The machine running ARES is trusted; the HMAC key in the
  environment is not accessible to attackers.
- Logs analysed are from systems the operator administers
  or has explicit authorisation to analyse.

## Out of scope (v0.1)

- Network exposure (the CLI is local only).
- External LLM providers (no data leaves the machine in v0.1).
- Multi-user authentication (single human operator).
