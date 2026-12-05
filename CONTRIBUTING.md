# Contributing to ARES

Thank you for contributing. ARES is a defensive security
project — contributions must keep it fail-closed.

## Rules

1. No hardcoded secrets, keys or tokens — ever.
2. No `eval`/`exec`, no `shell=True`, no pickle on untrusted data.
3. Every new feature needs a test. Every bypass attempt needs
   a test that proves it is refused.
4. Run the full test suite before submitting:
   `python -m unittest discover -s tests -v`
5. Keep the core standard-library only (v0.1). New dependencies
   need a justified architectural reason.
6. Write in English in code and in the main README; Portuguese
   is welcome in `README-pt.md`.

## Workflow

1. Fork, create a branch, make focused changes.
2. Add/update tests.
3. Open a pull request describing the change and the tests run.
