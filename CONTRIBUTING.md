# Contributing to ARES

Thank you for contributing. ARES is a defensive security platform —
local-first, fail-closed — and contributions must keep it that way:
**AI agents propose, humans approve, everything is audited.**

## Prerequisites

- **Python 3.10 or newer.** The core is standard-library only; there
  are no runtime dependencies to install.
- **Git** and a GitHub account.
- Optional, only for the full stack: **Docker** (for
  `docker compose up`) and **Ollama** on localhost (the AI engine falls
  back to a deterministic offline mode when Ollama is down, so it is
  *not* required to develop or test ARES).
- Set a throwaway key for local audit experiments:
  `export ARES_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"`
  Never commit a real key.

## Running the tests

Run the full suite before and after your change:

```bash
python -m unittest discover -s tests -v
```

All tests must pass, fully offline. A change that only works with a
network connection or a cloud API key is not acceptable in the core.

## Ground rules

1. **Fail-closed, always.** If authorisation, integrity or validation
   fails, nothing executes. A contribution that turns a refusal into a
   silent pass will be rejected.
2. **No self-approval.** An agent must never approve its own operation
   or grant itself a permission — do not weaken the policy engine's
   separation between proposer and approver.
3. **No hardcoded secrets, keys or tokens — ever.**
4. **No `eval`/`exec`, no `shell=True`, no pickle on untrusted data.**
5. **Every new feature needs a test. Every bypass attempt needs a test
   that proves it is refused.** The bypass tests are the heart of this
   project; a security fix without a regression test is incomplete.
6. **Standard library only** for the core. New dependencies need a
   justified architectural reason, discussed in an issue first.
7. **Auditability is a feature.** New sensitive operations must write
   to the HMAC-SHA256 audit chain; a step that cannot be audited does
   not run.

## Workflow (D4)

This repository follows the maintainer's **D4 workflow** — nothing is
pushed straight to `main`:

1. **Branch** — create a branch from `main` named after the change
   (e.g. `fix/audit-chain-verify`, `feat/new-scanner-rule`).
2. **Change** — small, focused commits. Scanner rules live with the
   scanner, policy changes with the policy engine; do not mix
   unrelated changes in one PR.
3. **Test** — run the full suite (`python -m unittest discover -s tests -v`)
   and, when you touch the CLI, the relevant demo from the README
   (e.g. `python -m ares scan examples/vulnerable.py`).
4. **Pull request** — open the PR against `main`, fill in the PR
   template (change, tests run, evidence), and wait for the
   maintainer's review. PRs are merged only after explicit approval.

## Code style

- Plain, readable Python — this codebase is meant to be audited by
  humans, so clarity beats cleverness.
- English in code, comments and the main `README.md`; Portuguese is
  welcome in `README-pt.md` and discussion threads.
- Keep modules single-responsibility, matching the existing layout
  (`ares/` package: core, policy, audit, agents, scanner, intelligence).

## Reporting a security issue in ARES itself

Do **not** open a public issue with exploit details. Follow
[SECURITY.md](SECURITY.md) and use a private GitHub Security Advisory.
