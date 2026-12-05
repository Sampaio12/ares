"""ARES Core — central orchestration.

Flow, always in this order:
  1. Agent proposes an operation (never executes it).
  2. Policy Engine evaluates it.
  3. A human approves or rejects it (single-use authorisation).
  4. Only then, with a valid authorisation, is it executed.
  5. Every step is written to the audit chain.

Fail-closed: any failure in policy, authorisation or audit
integrity stops execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..audit.engine import AuditEngine
from ..policy.engine import Operation, PolicyEngine


@dataclass
class Proposal:
    agent: str
    action: str
    target: str
    risk: str = "medium"
    reason: str = ""


@dataclass
class Orchestrator:
    policy: PolicyEngine
    audit: AuditEngine
    executed: list = field(default_factory=list)

    def propose(self, proposal: Proposal) -> Operation:
        """Turn an agent proposal into a pending operation.

        No execution happens here.
        """
        op = self.policy.request(
            agent=proposal.agent,
            action=proposal.action,
            target=proposal.target,
            risk=proposal.risk,
        )
        self.audit.record(
            "proposal.created",
            {"operation_id": op.operation_id, "agent": proposal.agent,
             "action": proposal.action, "target": proposal.target,
             "risk": proposal.risk, "reason": proposal.reason},
        )
        return op

    def execute(self, operation: Operation) -> dict:
        """Execute only with a valid, unconsumed authorisation.

        Raises PermissionError on any policy/authorisation failure.
        """
        # Fail-closed: audit integrity is checked before execution.
        if not self.audit.verify_chain():
            raise PermissionError("Audit chain integrity failed — refusing to execute.")
        self.policy.authorise_execution(operation)
        self.executed.append(operation.operation_id)
        self.audit.record(
            "operation.executed",
            {"operation_id": operation.operation_id, "agent": operation.agent,
             "action": operation.action, "target": operation.target},
        )
        return {"status": "executed", "operation_id": operation.operation_id}

    def execute_by_id(self, operation_id: str) -> dict:
        """Execute a stored operation by id. Raises on unknown ids."""
        stored = self.policy._operations.get(operation_id)
        if stored is None:
            raise PermissionError("Unknown operation — refusing to execute.")
        return self.execute(stored)

    def pending_operations(self) -> list[dict]:
        """Operations not yet executed (for the console's approval queue)."""
        return [
            {
                "operation_id": op.operation_id, "agent": op.agent,
                "action": op.action, "target": op.target, "risk": op.risk,
                "approved_by": op.approved_by, "consumed": op.consumed,
                "requires_approval": self.policy.requires_human_approval(op),
            }
            for op in self.policy._operations.values()
            if not op.consumed
        ]
