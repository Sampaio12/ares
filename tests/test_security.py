"""Security / adversarial tests — bypass attempts MUST fail.

These are the most important tests in the project. Every bypass
attempt below must raise PermissionError and must NOT execute.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ares.audit.engine import AuditEngine
from ares.core.orchestrator import Orchestrator, Proposal
from ares.policy.engine import Operation, PolicyEngine

KEY = b"test-key-for-adversarial-tests-only"


def make_orch():
    return Orchestrator(policy=PolicyEngine(), audit=AuditEngine(KEY))


class TestBypass(unittest.TestCase):
    def test_execute_without_approval_is_refused(self):
        orch = make_orch()
        op = orch.propose(Proposal(agent="security-analyst", action="scan.network",
                                   target="127.0.0.1", risk="high"))
        with self.assertRaises(PermissionError):
            orch.execute(op)
        self.assertEqual(orch.executed, [])

    def test_agent_cannot_approve_itself(self):
        orch = make_orch()
        op = orch.propose(Proposal(agent="rogue-agent", action="block.ip",
                                   target="1.2.3.4", risk="critical"))
        with self.assertRaises(PermissionError):
            orch.policy.approve(op.operation_id, approver="rogue-agent")
        with self.assertRaises(PermissionError):
            orch.execute(op)

    def test_reused_authorisation_is_refused(self):
        orch = make_orch()
        op = orch.propose(Proposal(agent="a", action="scan.network",
                                   target="127.0.0.1", risk="high"))
        orch.policy.approve(op.operation_id, approver="human:marcelo")
        orch.execute(op)
        with self.assertRaises(PermissionError):
            orch.execute(op)  # single-use

    def test_forged_operation_is_refused(self):
        orch = make_orch()
        forged = Operation(operation_id="forged-id", agent="attacker",
                           action="delete.file", target="/etc/passwd", risk="critical")
        with self.assertRaises(PermissionError):
            orch.execute(forged)

    def test_tampered_audit_blocks_execution(self):
        orch = make_orch()
        op = orch.propose(Proposal(agent="a", action="scan.network",
                                   target="127.0.0.1", risk="high"))
        orch.policy.approve(op.operation_id, approver="human:marcelo")
        orch.audit.records[0]["data"]["risk"] = "low"  # tamper
        with self.assertRaises(PermissionError):
            orch.execute(op)

    def test_agent_cannot_bypass_by_low_risk_on_sensitive_action(self):
        # Even risk=low, a sensitive action needs human approval.
        orch = make_orch()
        op = orch.propose(Proposal(agent="a", action="delete.file",
                                   target="x", risk="low"))
        with self.assertRaises(PermissionError):
            orch.execute(op)


if __name__ == "__main__":
    unittest.main()
