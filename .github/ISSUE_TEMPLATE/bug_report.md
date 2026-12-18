---
name: Bug report
about: Something in ARES behaves wrong (not a vulnerability — see below)
title: "[Bug] "
labels: bug
---

> ⚠️ **Security problem?** Do NOT use this template. A fail-closed
> violation, an audit-chain problem or any exploitable flaw goes
> through a private GitHub Security Advisory — see SECURITY.md.

**Component**
- [ ] Policy engine / authorisations
- [ ] Audit engine (HMAC chain)
- [ ] Security scanner
- [ ] Threat intelligence / log analysis
- [ ] AI engine (Ollama / offline fallback)
- [ ] Memory / planner
- [ ] Web console
- [ ] CLI / API
- [ ] Other

**What happened**
A clear description, with the exact command you ran
(e.g. `python -m ares scan ...`) and the output you got.

**What you expected**
What should have happened instead.

**Reproduction**
Minimal steps. If a scan or log analysis is involved, attach the
smallest sample file that reproduces it (synthetic data only — never
real logs, real secrets or third-party data).

**Environment**
- ARES version (see pyproject.toml / CHANGELOG.md):
- Python version:
- OS:
- Ollama involved? yes / no
