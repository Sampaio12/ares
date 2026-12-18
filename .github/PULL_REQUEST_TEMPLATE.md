## What changed

<!-- One or two sentences. Link the issue if there is one. -->

## Type of change

- [ ] Bug fix
- [ ] New feature / scanner rule
- [ ] Policy or audit behaviour
- [ ] Documentation
- [ ] Refactor / tests

## Tests run

<!-- Paste the output of the full suite. -->

```bash
python -m unittest discover -s tests -v
```

## Checklist

- [ ] I created a branch from `main` (D4 workflow — no direct pushes to `main`)
- [ ] Full test suite passes, fully offline
- [ ] New features have tests; **bypass attempts have tests proving they are refused**
- [ ] The change stays fail-closed: on authorisation/integrity/validation failure, nothing executes
- [ ] No agent can approve its own operation or grant itself a permission
- [ ] No hardcoded secrets, no `eval`/`exec`, no `shell=True`, no pickle on untrusted data
- [ ] Core stays standard-library only (or the new dependency is justified in the linked issue)
- [ ] New sensitive operations write to the HMAC audit chain
