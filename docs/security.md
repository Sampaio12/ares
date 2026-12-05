# ARES — Security Policy (v0.2)

## Principles

- **Fail-closed:** if authorisation, integrity or validation
  fails, nothing executes.
- **Least privilege:** agents propose only; humans approve.
- **No self-approval:** an agent can never approve its own
  operation, and can never grant itself a permission.
- **No secrets in code:** no hardcoded credential, key or token.
  The HMAC key comes from `ARES_HMAC_KEY` at runtime only.
- **No dangerous execution:** no `eval`/`exec`, no `shell=True`,
  no `pickle` on untrusted data, no password in logs.
- **Audit everything:** every proposal, approval and execution
  is recorded in an HMAC-SHA256 chain. Tampering breaks the
  chain and blocks further execution.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Agent tries to execute without approval | Policy Engine refuses; tested in `test_security.py` |
| Agent approves itself | Self-approval is rejected |
| Authorisation reused | Single-use; second execution is refused |
| Forged operation | Unknown operation ID is refused |
| Audit log tampered | HMAC chain verification fails; execution blocked |
| Audit file tampered on disk | `AuditEngine.load` refuses it; `ares audit --verify` exits 1 |
| Secret leaked in log | Audit records contain no secrets; key is never logged |
| Scanner runs untrusted code | Scanner only reads text; it never executes it |
| Web Console exposed to the network | Binds 127.0.0.1 only; other hosts are refused |
| Oversized/malformed web request | 1 MB body limit; invalid JSON returns 400 |
| SQL injection via memory values | Parameterised queries only; tested with a hostile key |
| Model unavailable / Ollama down | Offline fallback, labelled as such; nothing blocks |
| Remote model endpoint configured | Rejected — Ollama must be on localhost |
| PostgreSQL driver missing | Clear error; SQLite remains the default |
| HMAC key missing | Fail-closed: audit cannot start; `ares audit` exits 1 with a clean error |

See `docs/threat-model.md` for the full model.

## Known false positives (self-scan)

Running `python -m ares scan ares/` reports 3 LOW (SEC014) hits,
all false positives, all by design:
- `ares/scanner/scanner.py` — the SEC014 rule definition itself
  (the literal string `http://` in the rule).
- `ares/ai/engine.py` — the fallback analyser's keyword list
  (the string `http://` as a keyword, not a URL).
- `ares/web/server.py` — the console startup message, which
  prints `http://{host}:…` where `host` is loopback-only by
  construction (`make_server` refuses any non-loopback host).
