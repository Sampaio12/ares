"""Audit Engine — HMAC-SHA256 chained audit trail.

Each record links to the previous record's HMAC, so tampering with
any record breaks the chain. The HMAC key is never stored in a
record and never logged; only the first 8 hex chars of a signature
are ever shown, for identification.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class AuditEngine:
    key: bytes
    records: list = field(default_factory=list)

    def record(self, event: str, data: dict) -> dict:
        previous = self.records[-1]["hmac"] if self.records else "GENESIS"
        entry = {
            "seq": len(self.records) + 1,
            "ts": int(time.time()),
            "event": event,
            "data": data,
            "prev": previous,
        }
        signature = hmac.new(
            self.key, _canonical(entry), hashlib.sha256
        ).hexdigest()
        entry["hmac"] = signature
        self.records.append(entry)
        return entry

    def verify_chain(self) -> bool:
        previous = "GENESIS"
        for entry in self.records:
            if entry.get("prev") != previous:
                return False
            check = dict(entry)
            expected = check.pop("hmac")
            actual = hmac.new(
                self.key, _canonical(check), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(actual, expected):
                return False
            previous = expected
        return True

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(r, sort_keys=True) for r in self.records)

    def save(self, path: str) -> None:
        """Persist the chain to a JSONL file (atomic-ish: write + replace)."""
        import os

        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(self.to_jsonl())
            if self.records:
                fh.write("\n")
        os.replace(tmp, path)

    @classmethod
    def load(cls, key: bytes, path: str) -> "AuditEngine":
        """Load a chain from disk. Raises ValueError if it is tampered.

        Fail-closed: a chain that does not verify is refused, never
        silently accepted.
        """
        engine = cls(key=key)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                engine.records.append(json.loads(line))
        if not engine.verify_chain():
            raise ValueError(
                f"Audit chain in {path} failed verification — refusing to load."
            )
        return engine
