"""Cross-file taint (vetgate/crossfile.py + languages/nodejs/xfile.py).

Practice cases live in fixtures/nodejs_xfile/<case>/ (2-4 files each). Vulnerable cases (v*) mark the sink line with
`EXPECT: RULE` in the file that holds the sink; safe cases (s*) have no marker and must stay silent. Each case runs
twice: a directory scan, and one scan per file on its own (the hook / single-file mode reads the other files lazily).
Run: python -m unittest tests.test_crossfile  (or: python tests/test_crossfile.py --report)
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

CASES = ROOT / "fixtures" / "nodejs_xfile"
SINK_RULES = {"SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL", "SSRF", "OPEN_REDIRECT", "XSS_RAW_HTML", "CODE_INJECTION", "NOSQL_INJ"}
EXPECT_RE = re.compile(r"EXPECT:\s*([A-Z_]+)")
CODE_SUFFIXES = {".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"}


def expected_of(case: Path) -> set[tuple[str, int, str]]:
    out = set()
    for f in case.rglob("*"):
        if f.suffix in CODE_SUFFIXES:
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
    """(expected, actual) for one case. A copy in a temp project with its own .git: nothing leaks between cases."""
    crossfile.reset()
    tmp = Path(tempfile.mkdtemp(prefix="xf_"))
    try:
        proj = tmp / "proj"
        shutil.copytree(case, proj)
        (proj / ".git").mkdir()
        if not per_file:
            actual = scan(proj, proj, proj)
        else:
            actual = set()
            for f in sorted(proj.rglob("*")):
                if f.suffix in CODE_SUFFIXES:
                    crossfile.reset()
                    actual |= scan(f, proj, proj)
        return expected_of(case), actual
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class CrossFileCases(unittest.TestCase):
    def check(self, per_file: bool):
        names = sorted(p.name for p in CASES.iterdir() if p.is_dir())
        self.assertGreaterEqual(len([n for n in names if n.startswith("v")]), 20)
        self.assertGreaterEqual(len([n for n in names if n.startswith("s")]), 12)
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
    def test_cycle_and_missing_import(self):
        crossfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xf_"))
        try:
            (tmp / ".git").mkdir()
            (tmp / "a.js").write_text("const b = require('./b');\nexports.f = (x) => b.g(x);\n"
                                      "const nope = require('./missing');\nnope.h(1);\n", encoding="utf-8")
            (tmp / "b.js").write_text("const a = require('./a');\nexports.g = (x) => a.f(x);\n", encoding="utf-8")
            (tmp / "c.js").write_text("const a = require('./a');\nrouter.get('/', (req, res) => res.json(a.f(req.query.q)));\n",
                                      encoding="utf-8")
            (tmp / "bad.js").write_text("const a = require('./a');\nfunction ((( {\n", encoding="utf-8")
            os.chdir(tmp)
            args = build_parser().parse_args([str(tmp), "--focus", "security", "--no-config", "--no-baseline", "--include-tests", "--no-fail"])
            report, _ = run(args)  # no exception, no hang
            self.assertGreaterEqual(report["scanned_files"], 3)
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cache_follows_mtime(self):
        crossfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xf_"))
        try:
            (tmp / ".git").mkdir()
            svc = tmp / "svc.js"
            svc.write_text("exports.q = (id) => db.query('SELECT 1 WHERE id = ' + id);\n", encoding="utf-8")
            route = tmp / "r.js"
            route.write_text("const s = require('./svc');\nrouter.get('/', (req, res) => res.json(s.q(req.query.id)));\n",
                             encoding="utf-8")
            first = scan(route, tmp, tmp)
            self.assertIn(("svc.js", 1, "SQL_INJ"), first)
            svc.write_text("exports.q = (id) => db.query('SELECT 1 WHERE id = $1', [id]);\n", encoding="utf-8")
            st = svc.stat()
            os.utime(svc, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            self.assertEqual(scan(route, tmp, tmp), set())
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if "--report" in sys.argv:
        for name in sorted(p.name for p in CASES.iterdir() if p.is_dir()):
            for per_file in (False, True):
                exp, act = run_case(CASES / name, per_file)
                tag = "ok " if exp == act else "BAD"
                print(f"[{tag}] {name} {'file' if per_file else 'dir '} missed={sorted(exp - act)} extra={sorted(act - exp)}")
    else:
        unittest.main()
