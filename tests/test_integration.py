"""Integration tests — full propose -> approve -> execute flow."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ares.agents.agents import CoordinatorAgent
from ares.audit.engine import AuditEngine
from ares.core.orchestrator import Orchestrator, Proposal
from ares.policy.engine import PolicyEngine
from ares.scanner.scanner import scan_file

KEY = b"test-key-for-integration-tests-only"


class TestFlow(unittest.TestCase):
    def setUp(self):
        self.orch = Orchestrator(policy=PolicyEngine(), audit=AuditEngine(KEY))

    def test_full_approved_flow(self):
        op = self.orch.propose(Proposal(
            agent="security-analyst", action="scan.network",
            target="127.0.0.1", risk="high", reason="test"))
        self.orch.policy.approve(op.operation_id, approver="human:marcelo")
        result = self.orch.execute(op)
        self.assertEqual(result["status"], "executed")
        self.assertTrue(self.orch.audit.verify_chain())

    def test_coordinator_to_execution(self):
        findings = CoordinatorAgent().analyse(
            {"scanner_findings": scan_file("examples/vulnerable.py")})
        self.assertGreater(len(findings), 0)
        proposal = findings[0]
        op = self.orch.propose(Proposal(
            agent="vulnerability-analyst", action="read.log",
            target="examples/sample_auth.log", risk="medium",
            reason=proposal.title))
        self.orch.policy.approve(op.operation_id, approver="human:marcelo")
        self.assertEqual(self.orch.execute(op)["status"], "executed")


if __name__ == "__main__":
    unittest.main()
