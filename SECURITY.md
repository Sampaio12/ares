# Security Policy

## Reporting a vulnerability

Do **not** open a public issue with exploit details. Report privately
through this repository's **GitHub Security Advisories**
(*Security → Advisories → Report a vulnerability*), or contact the
maintainer through their GitHub profile
([@Sampaio12](https://github.com/Sampaio12)).

Please include: the affected component (policy engine, audit chain,
scanner, AI engine, web console…), the exact steps or input that
trigger the problem, and — for a fail-closed violation — the operation
that executed when it should have been refused.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x (current) | ✅ Yes |
| 0.1.x | ❌ No — please upgrade to 0.2.x |

Only the latest release line receives security fixes. ARES is
pre-1.0 and developed by a small team on a best-effort basis: the goal
is to **acknowledge a private report within 7 days** and prioritise
anything that breaks the fail-closed guarantee. That is an aspiration,
not a guaranteed SLA.

## Security principles

ARES is built to be audited. The properties a report is most likely to
concern — and that fixes must never weaken — are:

- **Fail-closed:** authorisation, integrity or validation failure
  means no execution.
- **No self-approval:** an agent can never approve its own operation
  or grant itself a permission.
- **No hardcoded secrets:** the HMAC key comes from the environment
  (`ARES_HMAC_KEY`), never from the repository.
- **No `eval`/`exec`, no `shell=True`, no pickle on untrusted data.**
- **Auditable:** the audit trail is an HMAC-SHA256 chain; tampering
  breaks the chain and blocks execution.
- **Local-first:** no cloud, no API key, no code leaves the machine
  (the optional AI engine talks only to Ollama on localhost).

## Scope note

ARES is a **defensive** platform for systems you own or are authorised
to assess. Reports about using ARES against third-party systems are
out of scope — that use is contrary to the project's purpose.
