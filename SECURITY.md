# Security Policy

## Reporting a vulnerability

Do **not** open a public issue with exploit details. Use a
private security advisory on GitHub, or contact the maintainer
through the profile. We will acknowledge within 7 days.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Security principles

- Fail-closed: authorisation, integrity or validation failure
  means no execution.
- No hardcoded secrets; the HMAC key comes from the environment.
- No `eval`/`exec`, no `shell=True`, no pickle on untrusted data.
- Audit trail is HMAC-SHA256 chained; tampering is detected.
