"""Policy Engine — rules and single-use authorisations.

Rules (fail-closed):
- No agent may grant a permission to itself.
- No agent may approve its own operation.
- Sensitive actions always require a human approval.
- An authorisation is single-use and expires.
- Without a valid authorisation, execution is refused.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

SENSITIVE_ACTIONS = frozenset({
    "scan.network", "scan.host", "read.log", "quarantine.file",
    "block.ip", "delete.file", "modify.config", "run.command",
})

# Risk levels that always need human approval, even for non-sensitive actions.
HIGH_RISK = frozenset({"high", "critical"})


@dataclass
class Operation:
    operation_id: str
    agent: str
    action: str
    target: str
    risk: str
    approved_by: str | None = None
    approved_at: float | None = None
    consumed: bool = False
    expires_at: float = 0.0


@dataclass
class PolicyEngine:
    ttl_seconds: int = 600
    _operations: dict = field(default_factory=dict)

    def request(self, *, agent: str, action: str, target: str,
                risk: str = "medium") -> Operation:
        if risk not in {"low", "medium", "high", "critical"}:
            raise ValueError(f"Unknown risk level: {risk!r}")
        op = Operation(
            operation_id=secrets.token_hex(8),
            agent=agent, action=action, target=target, risk=risk,
            expires_at=time.time() + self.ttl_seconds,
        )
        self._operations[op.operation_id] = op
        return op

    def requires_human_approval(self, op: Operation) -> bool:
        return op.action in SENSITIVE_ACTIONS or op.risk in HIGH_RISK

    def approve(self, operation_id: str, *, approver: str) -> Operation:
        """Human approval. The approver may never be the requesting agent."""
        op = self._operations.get(operation_id)
        if op is None:
            raise PermissionError("Unknown operation.")
        if approver == op.agent:
            raise PermissionError(
                "Self-approval is forbidden: an agent cannot approve its own operation."
            )
        if not approver:
            raise PermissionError("Approver is required.")
        if time.time() > op.expires_at:
            raise PermissionError("Authorisation expired.")
        op.approved_by = approver
        op.approved_at = time.time()
        return op

    def authorise_execution(self, op: Operation) -> None:
        """Check a stored operation before execution. Raises on any failure."""
        stored = self._operations.get(op.operation_id)
        if stored is None or stored is not op:
            raise PermissionError("Unknown operation — refusing to execute.")
        if stored.consumed:
            raise PermissionError("Authorisation already consumed (single-use).")
        if time.time() > stored.expires_at:
            raise PermissionError("Authorisation expired.")
        if self.requires_human_approval(stored) and not stored.approved_by:
            raise PermissionError(
                "Human approval required for this operation — refusing to execute."
            )
        stored.consumed = True
