"""Tests for Phase 2 — AI Engine (Ollama + offline fallback), Memory, Planner."""
import os
import tempfile
import unittest

from ares.ai.engine import AIEngine, OllamaClient
from ares.memory.store import MemoryStore
from ares.planner.planner import Planner


class FakeOllama:
    """A fake Ollama client that always answers (injected in tests)."""

    def __init__(self, text="model answer"):
        self.text = text
        self.model = "fake-model"
        self.calls = []

    def generate(self, prompt):
        self.calls.append(prompt)
        return self.text

    def ping(self):
        return True


class FailingOllama:
    def __init__(self):
        self.model = "fake-model"

    def generate(self, prompt):
        raise RuntimeError("connection refused")

    def ping(self):
        return False


class TestOllamaClient(unittest.TestCase):
    def test_remote_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            OllamaClient(base_url="http://example.com:11434")

    def test_ping_false_when_down(self):
        # Nothing listens on this port in the test environment.
        client = OllamaClient(base_url="http://127.0.0.1:59999", timeout_seconds=1.0)
        self.assertFalse(client.ping())

    def test_generate_raises_when_down(self):
        client = OllamaClient(base_url="http://127.0.0.1:59999", timeout_seconds=1.0)
        with self.assertRaises(RuntimeError):
            client.generate("hello")


class TestAIEngine(unittest.TestCase):
    def test_model_path_when_available(self):
        engine = AIEngine(client=FakeOllama("model says hi"))
        result = engine.analyse("hello")
        self.assertEqual(result.provider, "ollama")
        self.assertFalse(result.fallback)
        self.assertEqual(result.text, "model says hi")

    def test_fallback_when_model_down(self):
        engine = AIEngine(client=FailingOllama())
        result = engine.analyse("password = 'secret123'")
        self.assertEqual(result.provider, "fallback")
        self.assertTrue(result.fallback)
        self.assertIn("offline fallback", result.text.lower())

    def test_fallback_never_raises(self):
        engine = AIEngine(client=FailingOllama())
        result = engine.analyse("anything at all")
        self.assertIsInstance(result.text, str)
        self.assertTrue(result.text)

    def test_empty_prompt_rejected(self):
        engine = AIEngine(client=FakeOllama())
        with self.assertRaises(ValueError):
            engine.analyse("   ")

    def test_summarise_empty_findings(self):
        engine = AIEngine(client=FailingOllama())
        result = engine.summarise_findings([])
        self.assertIn("No findings", result.text)

    def test_summarise_findings_uses_fallback(self):
        engine = AIEngine(client=FailingOllama())
        findings = [{"rule_id": "SEC001", "severity": "critical",
                     "message": "Hardcoded secret", "file": "a.py", "line": 1}]
        result = engine.summarise_findings(findings)
        self.assertTrue(result.fallback)
        self.assertIn("critical", result.text)


class TestMemoryStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "test.db")
        self.store = MemoryStore(self.path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_put_get_roundtrip(self):
        self.store.put("fact", "python", "Python 3.12")
        self.assertEqual(self.store.get("fact", "python"), "Python 3.12")

    def test_get_missing_returns_none(self):
        self.assertIsNone(self.store.get("fact", "nope"))

    def test_put_replaces(self):
        self.store.put("fact", "k", "v1")
        self.store.put("fact", "k", "v2")
        self.assertEqual(self.store.get("fact", "k"), "v2")

    def test_list_and_search(self):
        self.store.put("fact", "a", "hardcoded password here")
        self.store.put("note", "b", "something else")
        self.assertEqual(len(self.store.list()), 2)
        self.assertEqual(len(self.store.list("fact")), 1)
        self.assertEqual(len(self.store.search("password")), 1)

    def test_delete(self):
        self.store.put("fact", "k", "v")
        self.assertTrue(self.store.delete("fact", "k"))
        self.assertIsNone(self.store.get("fact", "k"))
        self.assertFalse(self.store.delete("fact", "k"))

    def test_sql_injection_attempt_is_just_text(self):
        # A hostile key must be stored as data, never executed as SQL.
        evil = "x'; DROP TABLE memories; --"
        self.store.put("fact", evil, "v")
        self.assertEqual(self.store.get("fact", evil), "v")
        self.assertEqual(self.store.count(), 1)

    def test_persists_across_reopen(self):
        self.store.put("fact", "k", "v")
        self.store.close()
        reopened = MemoryStore(self.path)
        try:
            self.assertEqual(reopened.get("fact", "k"), "v")
        finally:
            reopened.close()


class TestPlanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = MemoryStore(os.path.join(self.tmp.name, "test.db"))
        self.planner = Planner(store=self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_scan_goal_has_steps(self):
        plan = self.planner.create_plan("audit the code", target="app.py")
        self.assertGreaterEqual(len(plan.steps), 2)
        self.assertEqual(plan.goal, "audit the code")
        self.assertIsNotNone(plan.next_step())

    def test_incident_plan_flags_approval(self):
        plan = self.planner.create_plan("respond to incident", target="srv1")
        sensitive = [s for s in plan.steps if s.action in ("block.ip", "scan.host")]
        self.assertTrue(sensitive)
        self.assertTrue(all(s.needs_approval for s in sensitive))

    def test_empty_goal_rejected(self):
        with self.assertRaises(ValueError):
            self.planner.create_plan("   ")

    def test_save_load_roundtrip(self):
        plan = self.planner.create_plan("harden the server", target="srv1")
        loaded = self.planner.load(plan.plan_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.goal, plan.goal)
        self.assertEqual(len(loaded.steps), len(plan.steps))

    def test_load_missing_returns_none(self):
        self.assertIsNone(self.planner.load("does-not-exist"))

    def test_progress_and_mark_done(self):
        plan = self.planner.create_plan("audit the code", target="app.py")
        self.assertEqual(plan.progress, 0.0)
        plan.mark_done(0)
        self.assertGreater(plan.progress, 0.0)
        with self.assertRaises(IndexError):
            plan.mark_done(999)

    def test_planner_without_store(self):
        planner = Planner(store=None)
        plan = planner.create_plan("audit the code")
        self.assertIsNotNone(plan)
        self.assertIsNone(planner.load(plan.plan_id))


if __name__ == "__main__":
    unittest.main()
