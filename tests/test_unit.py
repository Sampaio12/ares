"""Unit tests — policy, audit, scanner, intelligence, agents."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ares.agents.agents import CoordinatorAgent
from ares.audit.engine import AuditEngine
from ares.core.orchestrator import Orchestrator
from ares.intelligence.correlator import analyse_auth_log
from ares.policy.engine import PolicyEngine
from ares.scanner.scanner import scan_file, scan_text

KEY = b"test-key-for-unit-tests-only"


def make_orch():
    return Orchestrator(policy=PolicyEngine(), audit=AuditEngine(KEY))


class TestPolicy(unittest.TestCase):
    def test_sensitive_action_requires_approval(self):
        p = PolicyEngine()
        op = p.request(agent="a", action="scan.network", target="x", risk="low")
        self.assertTrue(p.requires_human_approval(op))

    def test_low_risk_non_sensitive_needs_no_approval(self):
        p = PolicyEngine()
        op = p.request(agent="a", action="read.report", target="x", risk="low")
        self.assertFalse(p.requires_human_approval(op))

    def test_self_approval_forbidden(self):
        p = PolicyEngine()
        op = p.request(agent="agent-x", action="scan.network", target="x")
        with self.assertRaises(PermissionError):
            p.approve(op.operation_id, approver="agent-x")

    def test_unknown_operation_rejected(self):
        p = PolicyEngine()
        with self.assertRaises(PermissionError):
            p.approve("no-such-id", approver="human:ana")


class TestAudit(unittest.TestCase):
    def test_chain_valid(self):
        a = AuditEngine(KEY)
        a.record("a", {"x": 1})
        a.record("b", {"x": 2})
        self.assertTrue(a.verify_chain())

    def test_tamper_breaks_chain(self):
        a = AuditEngine(KEY)
        a.record("a", {"x": 1})
        a.records[0]["data"]["x"] = 999
        self.assertFalse(a.verify_chain())

    def test_wrong_key_breaks_chain(self):
        a = AuditEngine(KEY)
        a.record("a", {"x": 1})
        b = AuditEngine(b"other-key")
        b.records = a.records
        self.assertFalse(b.verify_chain())


class TestScanner(unittest.TestCase):
    def test_vulnerable_example_has_findings(self):
        findings = scan_file("examples/vulnerable.py")
        ids = {f["rule_id"] for f in findings}
        for expected in ("SEC001", "SEC002", "SEC003", "SEC004", "SEC005",
                         "SEC006", "SEC007", "SEC008", "SEC009"):
            self.assertIn(expected, ids, f"missing {expected}")

    def test_safe_example_clean(self):
        self.assertEqual(scan_file("examples/safe.py"), [])

    def test_no_eval_in_scanner_itself(self):
        findings = scan_text("eval(x)")
        self.assertEqual(findings[0]["rule_id"], "SEC002")


class TestIntelligence(unittest.TestCase):
    def test_brute_force_detection(self):
        r = analyse_auth_log("examples/sample_auth.log", threshold=5)
        self.assertEqual(r["total_failures"], 9)
        self.assertEqual(r["suspicious_ips"], {"203.0.113.10": 6})
        self.assertEqual(r["accepted_logins"], 1)


class TestAgents(unittest.TestCase):
    def test_coordinator_aggregates(self):
        c = CoordinatorAgent()
        findings = c.analyse({"scanner_findings": scan_file("examples/vulnerable.py")})
        self.assertGreater(len(findings), 5)


if __name__ == "__main__":
    unittest.main()
