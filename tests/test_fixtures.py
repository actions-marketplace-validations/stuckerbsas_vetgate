"""Stdlib-only test entry point: every fixture must match its EXPECT markers exactly.

Run: python -m unittest discover -s tests
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import render_sarif, suppressions  # noqa: E402
from run_fixtures import check_fixture  # noqa: E402


class FixtureTests(unittest.TestCase):
    def test_fixtures(self):
        ran = 0
        for name in languages.LANGUAGE_PACKAGES:
            lang = languages.get(name)
            for fx in sorted((ROOT / "fixtures" / name).glob("*_fixture.*")):
                with self.subTest(fixture=f"{name}/{fx.name}"):
                    self.assertEqual(check_fixture(fx, lang), [])
                    ran += 1
        self.assertGreater(ran, 0, "no fixtures found")


class CoreTests(unittest.TestCase):
    def test_suppressions(self):
        src = b"a // vetgate-ignore: SQL_INJ, CMD_INJ\nb\nc // vetgate-ignore\n"
        s = suppressions(src)
        self.assertEqual(s[1], {"SQL_INJ", "CMD_INJ"})
        self.assertEqual(s[2], {"SQL_INJ", "CMD_INJ"})
        self.assertIsNone(s[3])

    def test_sarif_shape(self):
        res = [{"findings": [{"file": "a.cs", "line": 3, "rule": "SQL_INJ", "severity": "high", "confidence": 1.0,
                              "engine": "deterministic", "source": "x", "guard": "g", "sink": "s", "reason": "r"}]}]
        sarif = render_sarif(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")


class FeedbackTests(unittest.TestCase):
    def test_redaction(self):
        from vetgate.feedback import NO_SNIPPET_RULES, redact
        out = redact('var cs = "Server=x;Password=hunter2pass;"; var k = "ghp_' + "a" * 36 + '";')
        self.assertNotIn("hunter2pass", out)
        self.assertNotIn("ghp_", out)
        self.assertIn("HARDCODED_SECRET", NO_SNIPPET_RULES)

    def test_window_fails_closed(self):
        import tempfile
        from vetgate.feedback import _window
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "A.cs"
            f.write_text('var a = 1;\nvar cfg = new { "Password": "x9!q", Other = 2 };\n'
                         'var blob = "QWxhZGRpbjpvcGVuIHNlc2FtZQQWxhZGRp";\nProcess.Start(t);\n', encoding="utf-8")
            w = _window(f, 4, "CMD_INJ")
            self.assertNotIn("x9!q", w)
            self.assertNotIn("QWxhZGRpbjpv", w)
            self.assertIn("Process.Start(t);", w)
            f.write_text('var k = @"\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo\n'
                         'abcDEF123/+xyz\n-----END RSA PRIVATE KEY-----";\nProcess.Start(t);\n', encoding="utf-8")
            w = _window(f, 7, "CMD_INJ")
            self.assertNotIn("MIIEow", w)
            self.assertNotIn("abcDEF123", w)
            self.assertIn("Process.Start(t);", w)

    def test_log_resolve_and_report(self):
        import os
        import shutil
        import tempfile
        from vetgate import feedback
        from vetgate.languages import for_path
        from vetgate.core import finalize

        tmp = Path(tempfile.mkdtemp())
        try:
            os.environ["VETGATE_HOME"] = str(tmp / "home")
            os.environ.pop("VETGATE_NO_LOG", None)
            code = tmp / "Ctl.cs"
            code.write_text(
                "using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\n"
                "public class C : ControllerBase {\n"
                "  [HttpPost] public void A([FromQuery] string t) { Process.Start(t); }\n"
                "  [HttpPost] public void B([FromQuery] string u) { Process.Start(u); }\n}\n", encoding="utf-8")
            lang = for_path(code)
            src = code.read_bytes()
            fs = [f for f in finalize(code, lang.analyze(code, src, ["security"], {})[0], "medium", src)]
            self.assertEqual(len(fs), 2)
            feedback.log_findings(fs)
            feedback.log_findings(fs)  # duplicates are not logged twice
            self.assertEqual(len(feedback._load()), 2)
            text = code.read_text(encoding="utf-8")
            text = text.replace("Process.Start(t);", "/* removed */")
            text = text.replace("Process.Start(u); }", "Process.Start(u); } // vetgate-ignore: CMD_INJ")
            code.write_text(text, encoding="utf-8")
            counts = feedback.resolve()
            self.assertEqual(counts.get("fixed"), 1)
            self.assertEqual(counts.get("suppressed"), 1)
            out = tmp / "cases.jsonl"
            self.assertEqual(feedback.export_dataset(out), 2)
            import json as _json
            labels = sorted(_json.loads(x)["label"] for x in out.read_text(encoding="utf-8").splitlines())
            self.assertEqual(labels, [0, 1])
            url, body = feedback.build_report(f"{code}:5", "false-positive")
            self.assertIn("issues/new", url)
            self.assertIn("Process.Start(u)", body)
        finally:
            os.environ.pop("VETGATE_HOME", None)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
