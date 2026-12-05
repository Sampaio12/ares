"""Core configuration — no secrets here, ever.

Secrets (HMAC key, API tokens) are supplied at runtime via environment
variables, never hardcoded and never written to logs or audit records.
"""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    hmac_key_env: str = "ARES_HMAC_KEY"
    default_risk_threshold: str = "high"
    audit_file: str = "ares-audit.jsonl"

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            audit_file=os.environ.get("ARES_AUDIT_FILE", "ares-audit.jsonl"),
        )

    def hmac_key(self) -> bytes:
        """Return the HMAC key, or raise if it is not configured.

        Fail-closed: without a key the audit engine cannot start.
        The key value is never logged.
        """
        raw = os.environ.get(self.hmac_key_env)
        if not raw:
            raise RuntimeError(
                "ARES_HMAC_KEY is not set. Set it in the environment; "
                "never commit a key to the repository."
            )
        return raw.encode("utf-8")
