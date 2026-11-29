"""performance focus: thresholds, focus wiring, C# string-concat dedupe with practices, SARIF output."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import cli, config, languages  # noqa: E402

CS = b"""class A { void M(int a, System.Collections.Generic.List<string> xs) {
  string s = "";
  if (a > 0) { if (a > 1) { if (a > 2) { foreach (var x in xs) { s += x; } } } }
} }"""


def rules(findings, rule):
    return [f for f in findings if f["rule"] == rule]


class PerformanceTests(unittest.TestCase):
    def test_config_accepts_focus_and_thresholds(self):
        cfg = config.parse({"focus": ["performance"],
                            "thresholds": {"max_nesting_depth": 2, "max_cyclomatic_complexity": 3}})
        self.assertEqual(cfg["focus"], ["performance"])
        self.assertEqual(cfg["thresholds"], {"max_nesting_depth": 2, "max_cyclomatic_complexity": 3})
        self.assertIn("performance", cli.ALL_FOCUSES)

    def test_thresholds_are_honoured(self):
        cs = languages.get("csharp")
        path = Path("a.cs")
        base, _ = cs.analyze(path, CS, ["performance"], {})
        self.assertEqual(rules(base, "DEEP_NESTING"), [])
        self.assertEqual(rules(base, "HIGH_COMPLEXITY"), [])
        tight, _ = cs.analyze(path, CS, ["performance"],
                              {"thresholds": {"max_nesting_depth": 2, "max_cyclomatic_complexity": 3}})
        self.assertEqual(len(rules(tight, "DEEP_NESTING")), 1)
        self.assertEqual(len(rules(tight, "HIGH_COMPLEXITY")), 1)

    def test_string_concat_not_double_reported(self):
        cs = languages.get("csharp")
        alone, _ = cs.analyze(Path("a.cs"), CS, ["performance"], {})
        self.assertEqual(len(rules(alone, "LOOP_INVARIANT_WORK")), 1)
        both, _ = cs.analyze(Path("a.cs"), CS, ["performance", "practices"], {})
        self.assertEqual(rules(both, "LOOP_INVARIANT_WORK"), [])
        self.assertEqual(len(rules(both, "STRING_CONCAT_IN_LOOP")), 1)

    def test_every_pack_with_code_supports_performance(self):
        for name in ("csharp", "nodejs", "php"):
            self.assertIn("performance", languages.get(name).FOCUSES)

    def test_sarif_run(self):
        fx = ROOT / "fixtures" / "php" / "performance_test_fixture.php"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main([str(fx), "--focus", "performance", "--format", "sarif", "--no-config",
                             "--no-baseline", "--no-fail"])
        self.assertEqual(code, 0)
        sarif = json.loads(buf.getvalue())
        ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertTrue({"QUERY_IN_LOOP", "LINEAR_LOOKUP_IN_LOOP", "DEEP_NESTING"} <= ids)
        self.assertTrue(all(r["level"] == "note" for r in sarif["runs"][0]["results"]))


if __name__ == "__main__":
    unittest.main()
