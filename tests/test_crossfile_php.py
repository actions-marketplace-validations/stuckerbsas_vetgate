"""Cross-file taint, PHP pack (vetgate/languages/php/xfile.py).

Practice cases live in fixtures/php_xfile/<case>/ (2-4 files each). Vulnerable cases (v*) mark the sink line with
`EXPECT: RULE` in the file that holds the sink; safe cases (s*) have no marker and must stay silent. Each case runs twice:
a directory scan, and one scan per file on its own (the hook / single-file mode resolves the other files itself).
Run: python -m unittest tests.test_crossfile_php
"""
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import crossfile  # noqa: E402
from vetgate.cli import build_parser, run  # noqa: E402

CASES = ROOT / "fixtures" / "php_xfile"
SINK_RULES = {"SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL", "SSRF", "OPEN_REDIRECT", "XSS_RAW_HTML", "CODE_INJECTION", "NOSQL_INJ",
              "LDAP_INJ", "INSECURE_DESERIALIZATION", "XXE"}
EXPECT_RE = re.compile(r"EXPECT:\s*([A-Z_]+)")


def expected_of(case: Path) -> set[tuple[str, int, str]]:
    out = set()
    for f in case.rglob("*.php"):
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), start=1):
            m = EXPECT_RE.search(line)
            if m:
                out.add((f.relative_to(case).as_posix(), i, m.group(1)))
    return out


def scan(target: Path, base: Path, cwd: Path) -> set[tuple[str, int, str]]:
    old = os.getcwd()
    os.chdir(cwd)
    try:
        args = build_parser().parse_args([str(target), "--focus", "security", "--min-severity", "medium", "--no-config",
                                          "--no-baseline", "--include-tests", "--no-fail"])
        report, _ = run(args)
    finally:
        os.chdir(old)
    out = set()
    for r in report["results"]:
        for f in r["findings"]:
            if f["rule"] in SINK_RULES:
                out.add((Path(r["file"]).resolve().relative_to(base.resolve()).as_posix(), f["line"], f["rule"]))
    return out


def run_case(case: Path, per_file: bool) -> tuple[set, set]:
    """(expected, actual) for one case, scanned as a copy in a temp project with its own .git."""
    crossfile.reset()
    tmp = Path(tempfile.mkdtemp(prefix="xfp_"))
    try:
        proj = tmp / "proj"
        shutil.copytree(case, proj)
        (proj / ".git").mkdir()
        if not per_file:
            actual = scan(proj, proj, proj)
        else:
            actual = set()
            for f in sorted(proj.rglob("*.php")):
                crossfile.reset()
                actual |= scan(f, proj, proj)
        return expected_of(case), actual
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class CrossFileCases(unittest.TestCase):
    def check(self, per_file: bool):
        names = sorted(p.name for p in CASES.iterdir() if p.is_dir())
        self.assertGreaterEqual(len([n for n in names if n.startswith("v")]), 24)
        self.assertGreaterEqual(len([n for n in names if n.startswith("s")]), 14)
        for name in names:
            with self.subTest(case=name, per_file=per_file):
                exp, act = run_case(CASES / name, per_file)
                self.assertEqual(sorted(exp - act), [], f"{name}: MISSED (false negative)")
                self.assertEqual(sorted(act - exp), [], f"{name}: UNEXPECTED (false alarm)")

    def test_directory_scan(self):
        self.check(False)

    def test_single_file_scans(self):
        self.check(True)


class Robustness(unittest.TestCase):
    def test_cycle_missing_include_and_syntax_error(self):
        crossfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xfp_"))
        try:
            (tmp / ".git").mkdir()
            (tmp / "a.php").write_text("<?php\nrequire_once 'b.php';\nrequire_once 'missing.php';\n"
                                       "function fa($x) { return fb($x); }\n", encoding="utf-8")
            (tmp / "b.php").write_text("<?php\nrequire_once 'a.php';\nfunction fb($x) { return fa($x); }\n", encoding="utf-8")
            (tmp / "c.php").write_text("<?php\nrequire 'a.php';\necho fa($_GET['q']);\n", encoding="utf-8")
            (tmp / "bad.php").write_text("<?php\nrequire 'a.php';\nfunction ((( {\n", encoding="utf-8")
            os.chdir(tmp)
            args = build_parser().parse_args([str(tmp), "--focus", "security", "--no-config", "--no-baseline", "--include-tests",
                                              "--no-fail"])
            report, _ = run(args)  # no exception, no hang
            self.assertGreaterEqual(report["scanned_files"], 3)
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cache_follows_mtime(self):
        crossfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xfp_"))
        try:
            (tmp / ".git").mkdir()
            svc = tmp / "svc.php"
            svc.write_text("<?php\nfunction q($id) { return mysqli_query($GLOBALS['c'], \"SELECT 1 WHERE id = $id\"); }\n",
                           encoding="utf-8")
            page = tmp / "page.php"
            page.write_text("<?php\nrequire 'svc.php';\nq($_GET['id']);\n", encoding="utf-8")
            self.assertIn(("svc.php", 2, "SQL_INJ"), scan(page, tmp, tmp))
            svc.write_text("<?php\nfunction q($id) { $id = (int) $id; return mysqli_query($GLOBALS['c'], \"SELECT 1 WHERE id = $id\"); }\n",
                           encoding="utf-8")
            st = svc.stat()
            os.utime(svc, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            self.assertEqual(scan(page, tmp, tmp), set())
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
