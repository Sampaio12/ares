"""Regression tests for bugs found during the v0.2 function-by-function review."""
import os
import tempfile
import unittest

from ares.api.cli import main as cli_main


class TestCliRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "cli.db")
        self._old = dict(os.environ)
        os.environ["ARES_DB"] = self.db

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._old)
        self.tmp.cleanup()

    def test_memory_search_positional_query(self):
        # Regression: `ares memory search password` used to search with
        # an empty query and return everything.
        self.assertEqual(cli_main(["memory", "put", "fact", "python", "Python 3.12"]), 0)
        self.assertEqual(
            cli_main(["memory", "put", "note", "sec", "hardcoded password is bad"]), 0)
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli_main(["memory", "search", "password"]), 0)
        self.assertIn("note/sec", buf.getvalue())
        self.assertNotIn("fact/python", buf.getvalue())

    def test_memory_search_no_query_is_error(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli_main(["memory", "search"]), 2)

    def test_audit_without_key_is_clean_error(self):
        os.environ.pop("ARES_HMAC_KEY", None)
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli_main(["audit", "--verify", "/tmp/nope.jsonl"]), 1)
        self.assertIn("ARES_HMAC_KEY is not set", buf.getvalue())
        self.assertNotIn("Traceback", buf.getvalue())

    def test_web_non_loopback_host_is_clean_error(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli_main(["web", "--host", "0.0.0.0", "--port", "18097"]), 1)
        self.assertIn("loopback", buf.getvalue())
        self.assertNotIn("Traceback", buf.getvalue())

    def test_scan_directory_scans_py_files(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["scan", "examples"])
        self.assertEqual(code, 0)
        self.assertIn("finding(s)", buf.getvalue())
        self.assertNotIn("Traceback", buf.getvalue())

    def test_localhost_http_is_not_flagged(self):
        from ares.scanner.scanner import scan_text
        self.assertEqual(
            scan_text("url = 'http://127.0.0.1:11434/api/tags'"), [])
        self.assertEqual(
            scan_text("url = 'http://localhost:8080/status'"), [])
        self.assertEqual(
            scan_text("url = 'http://[::1]:8080/status'"), [])
        self.assertEqual(
            scan_text("url = 'http://127.0.0.2:8080/status'"), [])
        flagged = scan_text("url = 'http://example.com/api'")
        self.assertTrue(any(f["rule_id"] == "SEC014" for f in flagged))

    def test_loopback_interpolated_url_can_be_suppressed(self):
        from ares.scanner.scanner import scan_text
        source = 'print(f"http://{host}:{port}/") # nosec SEC014'
        self.assertEqual(scan_text(source), [])

    def test_http_rule_definition_is_not_reported_as_a_url(self):
        from ares.scanner.scanner import scan_text
        self.assertEqual(scan_text('pattern = r"http://"'), [])

    def test_scan_missing_file_is_clean_error(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(["scan", "no-such-file.py"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main()
