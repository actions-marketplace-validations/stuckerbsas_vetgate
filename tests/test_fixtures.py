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


if __name__ == "__main__":
    unittest.main()
