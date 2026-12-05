"""Tests for Phase 3 — Web Console, Phase 4 — PostgreSQL fallback,
and audit persistence. All local, no network beyond loopback."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from ares.audit.engine import AuditEngine
from ares.db.store import connect_postgres, open_memory_store, postgres_available
from ares.web.server import ConsoleState, make_server


def _http(method, url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


class WebTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "web.db")
        self.state = ConsoleState(db_path=self.db_path)
        self.server = make_server("127.0.0.1", 0, state=self.state)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.state.store.close()
        self.tmp.cleanup()

    def test_status(self):
        status, body = _http("GET", f"{self.base}/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(body["version"], "0.2.0")
        self.assertEqual(body["backend"], "sqlite")
        self.assertTrue(body["audit_chain_valid"])
        self.assertIn("agents", body)

    def test_dashboard_html(self):
        with urllib.request.urlopen(f"{self.base}/", timeout=5) as resp:
            html = resp.read().decode()
        self.assertIn("ARES", html)
        self.assertIn("Console", html)
        self.assertNotIn("cdn", html.lower())

    def test_scan_endpoint(self):
        status, body = _http("POST", f"{self.base}/api/scan",
                             {"code": "password = 'secret123'\n"})
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["count"], 1)
        self.assertEqual(body["findings"][0]["rule_id"], "SEC001")

    def test_scan_empty_rejected(self):
        status, body = _http("POST", f"{self.base}/api/scan", {"code": "   "})
        self.assertEqual(status, 400)

    def test_log_endpoint(self):
        log = ("Failed password for root from 203.0.113.10 port 22 ssh2\n" * 6)
        status, body = _http("POST", f"{self.base}/api/log", {"log": log})
        self.assertEqual(status, 200)
        self.assertEqual(body["suspicious_ips"], {"203.0.113.10": 6})

    def test_ai_endpoint_fallback(self):
        # No Ollama in the test environment: must fall back, never 500.
        status, body = _http("POST", f"{self.base}/api/ai",
                             {"prompt": "password = 'secret123'"})
        self.assertEqual(status, 200)
        self.assertEqual(body["provider"], "fallback")
        self.assertTrue(body["fallback"])

    def test_plan_endpoint(self):
        status, body = _http("POST", f"{self.base}/api/plan",
                             {"goal": "audit the code", "target": "app.py"})
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(body["steps"]), 2)

    def test_propose_approve_execute_flow(self):
        status, body = _http("POST", f"{self.base}/api/propose",
                             {"agent": "security-analyst", "action": "scan.network",
                              "target": "127.0.0.1", "risk": "high"})
        self.assertEqual(status, 200)
        self.assertTrue(body["requires_approval"])
        op_id = body["operation_id"]
        # Execute without approval must be refused (403).
        status, body = _http("POST", f"{self.base}/api/execute",
                             {"operation_id": op_id})
        self.assertEqual(status, 403)
        # Approve as the agent itself must be refused.
        status, _ = _http("POST", f"{self.base}/api/approve",
                          {"operation_id": op_id, "approver": "security-analyst"})
        self.assertEqual(status, 403)
        # Human approval, then execution succeeds.
        status, body = _http("POST", f"{self.base}/api/approve",
                             {"operation_id": op_id, "approver": "human:marcelo"})
        self.assertEqual(status, 200)
        status, body = _http("POST", f"{self.base}/api/execute",
                             {"operation_id": op_id})
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "executed")

    def test_audit_endpoint_truncates_hmac(self):
        status, body = _http("GET", f"{self.base}/api/audit")
        self.assertEqual(status, 200)
        self.assertTrue(body["valid"])
        for record in body["records"]:
            self.assertLessEqual(len(record["hmac"]), 13)  # truncated, not full

    def test_rules_endpoint(self):
        status, body = _http("GET", f"{self.base}/api/rules")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["rules"]), 15)

    def test_unknown_route_404(self):
        status, _ = _http("GET", f"{self.base}/api/nope")
        self.assertEqual(status, 404)

    def test_non_loopback_host_rejected(self):
        with self.assertRaises(ValueError):
            make_server("0.0.0.0", 0, state=self.state)


class TestAuditPersistence(unittest.TestCase):
    def test_save_load_roundtrip(self):
        engine = AuditEngine(key=b"test-key")
        engine.record("test.event", {"x": 1})
        engine.record("test.event2", {"y": 2})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            engine.save(path)
            loaded = AuditEngine.load(b"test-key", path)
            self.assertEqual(len(loaded.records), 2)
            self.assertTrue(loaded.verify_chain())

    def test_tampered_file_refused(self):
        engine = AuditEngine(key=b"test-key")
        engine.record("test.event", {"x": 1})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            engine.save(path)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write('{"seq": 99, "event": "forged", "hmac": "00"}\n')
            with self.assertRaises(ValueError):
                AuditEngine.load(b"test-key", path)

    def test_wrong_key_refused(self):
        engine = AuditEngine(key=b"test-key")
        engine.record("test.event", {"x": 1})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            engine.save(path)
            with self.assertRaises(ValueError):
                AuditEngine.load(b"other-key", path)


class TestPostgresFallback(unittest.TestCase):
    def test_driver_absent_in_this_env(self):
        # No psycopg installed here: availability must report False
        # instead of crashing, and SQLite must be the fallback.
        self.assertFalse(postgres_available())

    def test_connect_without_url_raises_clear_error(self):
        with self.assertRaises(RuntimeError):
            connect_postgres(url=None)

    def test_open_store_defaults_to_sqlite(self):
        env = dict(os.environ)
        os.environ.pop("ARES_DATABASE_URL", None)
        os.environ.pop("DATABASE_URL", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.environ["ARES_DB"] = os.path.join(tmp, "fallback.db")
                store, backend = open_memory_store()
                try:
                    self.assertEqual(backend, "sqlite")
                    store.put("fact", "k", "v")
                    self.assertEqual(store.get("fact", "k"), "v")
                finally:
                    store.close()
        finally:
            os.environ.clear()
            os.environ.update(env)


if __name__ == "__main__":
    unittest.main()
