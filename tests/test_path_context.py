"""Path context (seeder / demo dirs) and numeric-only unserialize(). All code is synthetic."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.cli import build_parser, run  # noqa: E402
from vetgate.core import finalize  # noqa: E402

FAKE_SK = "sk-" + "proj-" + "a1b2c3d4e5" * 4
TOKEN_CS = "class T { string Token() { var r = new Random(); return r.Next().ToString(); } }\n"
SECRET_TS = f"export const client = {{ apiKey: '{FAKE_SK}' }};\n"


def cli_findings(files: dict[str, str]) -> list[tuple[str, str, str]]:
    with tempfile.TemporaryDirectory() as d:
        for rel, text in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        args = build_parser().parse_args([d, "--focus", "security", "--min-severity", "low", "--no-baseline",
                                          "--no-config", "--format", "json"])
        report, _ = run(args)
        return sorted((Path(r["file"]).relative_to(d).as_posix(), f["rule"], f["severity"])
                      for r in report["results"] for f in r["findings"])


class PathContextTests(unittest.TestCase):
    def test_token_random_reported_in_app_code_not_in_seeders(self):
        got = cli_findings({"src/Auth/Tokens.cs": TOKEN_CS, "util/Seeder/Steps/Step.cs": TOKEN_CS,
                            "tools/dev-tools/Gen.cs": TOKEN_CS, "src/Db/UserSeeder.cs": TOKEN_CS})
        self.assertEqual([g for g in got if g[1] == "INSECURE_RANDOM"],
                         [("src/Auth/Tokens.cs", "INSECURE_RANDOM", "medium")])

    def test_demo_secret_is_low_not_high(self):
        got = cli_findings({"app/client.ts": SECRET_TS, "demo/utils/client.ts": SECRET_TS,
                            "examples/basic/client.ts": SECRET_TS})
        sev = {f: s for f, r, s in got if r == "HARDCODED_SECRET"}
        self.assertEqual(sev, {"app/client.ts": "high", "demo/utils/client.ts": "low",
                               "examples/basic/client.ts": "low"})

    def test_demo_dir_above_the_scan_root_does_not_count(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "demo" / "proj"
            root.mkdir(parents=True)
            (root / "client.ts").write_text(SECRET_TS, encoding="utf-8")
            args = build_parser().parse_args([str(root), "--focus", "security", "--min-severity", "medium",
                                              "--no-baseline", "--no-config", "--format", "json"])
            report, _ = run(args)
            self.assertEqual([f["severity"] for r in report["results"] for f in r["findings"]], ["high"])


def php(code: str) -> list[tuple[int, str]]:
    path = Path("a.php")
    lang = languages.for_path(path)
    src = ("<?php\n" + code).encode()
    findings, _ = lang.analyze(path, src, ["security"], {})
    return [(f["line"], f["severity"]) for f in finalize(path, findings, "low", src) if f["rule"] == "INSECURE_DESERIALIZATION"]


class NumericUnserializeTests(unittest.TestCase):
    def test_cast_to_number_is_low(self):
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t = (int) $t;\necho $t;\n"), [(2, "low")])
        self.assertEqual(php("$n = (float) unserialize($_POST['x']);\n"), [(2, "low")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t = intval($t);\n"), [(2, "low")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\nif (settype($t, 'float')) { $t = $t; } else { $t = 0.0; }\n"),
                         [(2, "low")])

    def test_arithmetic_coercion_is_low(self):
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t += 0;\n"), [(2, "low")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t = $t + 0;\necho $t;\n"), [(2, "low")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t .= 'a';\n"), [(2, "high")])

    def test_any_other_use_stays_high(self):
        self.assertEqual(php("$t = unserialize($_POST['x']);\necho $t;\n"), [(2, "high")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t = htmlspecialchars($t);\necho $t;\n"), [(2, "high")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$t = $other;\necho $t;\n"), [(2, "high")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$n = intval($t);\necho $t;\n"), [(2, "high")])
        self.assertEqual(php("$t = unserialize($_POST['x']);\n$q = \"id=$t\";\n$t = (int) $t;\n"), [(2, "high")])


if __name__ == "__main__":
    unittest.main()
