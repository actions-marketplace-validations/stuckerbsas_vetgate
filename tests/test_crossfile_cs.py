"""Cross-file taint for C# (vetgate/crossfile.py + languages/csharp/xfile.py).

Practice cases live in fixtures/csharp_xfile/<case>/ (2-4 files each). Vulnerable cases (v*) mark the sink line with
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
from vetgate.languages.csharp import xfile as cs_xfile  # noqa: E402
from vetgate.cli import build_parser, run  # noqa: E402

CASES = ROOT / "fixtures" / "csharp_xfile"
SINK_RULES = {"SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL", "SSRF", "OPEN_REDIRECT", "XSS_RAW_HTML", "CODE_INJECTION", "NOSQL_INJ",
              "LDAP_INJ", "XPATH_INJ", "INSECURE_DESERIALIZATION", "REGEX_INJECTION"}
EXPECT_RE = re.compile(r"EXPECT:\s*([A-Z_]+)")
CODE_SUFFIXES = {".cs"}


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
    cs_xfile.reset()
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
                    cs_xfile.reset()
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
    def test_cycle_missing_type_and_broken_file(self):
        crossfile.reset()
        cs_xfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xf_"))
        try:
            (tmp / ".git").mkdir()
            (tmp / "A.cs").write_text("public class A { private readonly B _b; public string F(string x) => _b.G(x); "
                                      "private readonly Nope _n; public void K(string x) { _n.H(x); } }\n", encoding="utf-8")
            (tmp / "B.cs").write_text("public class B { private readonly A _a; public string G(string x) => _a.F(x); }\n", encoding="utf-8")
            (tmp / "C.cs").write_text("using Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase { private readonly A _a;\n"
                                      "[HttpGet(\"/\")] public IActionResult Get([FromQuery] string q) => Ok(_a.F(q)); }\n", encoding="utf-8")
            (tmp / "Bad.cs").write_text("public class Bad { void M( ( { \n", encoding="utf-8")
            os.chdir(tmp)
            args = build_parser().parse_args([str(tmp), "--focus", "security", "--no-config", "--no-baseline", "--include-tests", "--no-fail"])
            report, _ = run(args)  # no exception, no hang
            self.assertGreaterEqual(report["scanned_files"], 3)
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_relative_target_path(self):
        """The benchmark runs `vetgate <case-folder>` from the folder above: the target is a relative path."""
        crossfile.reset()
        cs_xfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xf_"))
        try:
            case = tmp / "case"
            shutil.copytree(CASES / "v02_path_service", case)
            (case / ".git").mkdir()
            os.chdir(tmp)
            args = build_parser().parse_args(["case", "--focus", "security", "--min-severity", "medium", "--no-config",
                                              "--no-baseline", "--include-tests", "--no-fail"])
            report, _ = run(args)
            found = {(Path(r["file"]).name, f["line"], f["rule"]) for r in report["results"] for f in r["findings"]}
            self.assertIn(("FileStore.cs", 15, "PATH_TRAVERSAL"), found)
        finally:
            os.chdir(ROOT)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_memo_key_follows_contents_not_size(self):
        """The reading of a call is memoized per (call, sink class, entries of the taint map for the names it mentions): a map
        in which one entry was swapped for another (same size) must give another key."""
        from vetgate.languages.csharp.common import TaintAnalyzer
        src = b"class C { void M(string a, string b) { Svc.Run(a + b); } }"
        from vetgate.languages.csharp import xfile as X
        root = X.cs_parser.parse(src).root_node
        an = TaintAnalyzer(root, src)
        inv = next(n for n in X.iter_nodes(root) if n.type == "invocation_expression")
        xf = X.XFile(Path("C.cs"), root, src)
        k1 = xf.memo_key(an, inv, {"a": "request data", "z": "other"})
        k2 = xf.memo_key(an, inv, {"b": "request data", "z": "other"})
        k3 = xf.memo_key(an, inv, {"a": "request data", "z": "unrelated change"})
        self.assertEqual(len({"a": 1, "z": 1}), len({"b": 1, "z": 1}))
        self.assertNotEqual(k1, k2)
        self.assertEqual(k1, k3)  # an entry the call does not mention does not matter

    def test_cache_follows_mtime(self):
        crossfile.reset()
        cs_xfile.reset()
        tmp = Path(tempfile.mkdtemp(prefix="xf_"))
        try:
            (tmp / ".git").mkdir()
            svc = tmp / "Svc.cs"
            svc.write_text("public class Svc { public string Q(string id) { return File.ReadAllText(\"/d/\" + id); } }\n", encoding="utf-8")
            route = tmp / "R.cs"
            route.write_text("using Microsoft.AspNetCore.Mvc;\npublic class R : ControllerBase { private readonly Svc _s;\n"
                             "[HttpGet(\"/\")] public IActionResult Get([FromQuery] string id) => Ok(_s.Q(id)); }\n", encoding="utf-8")
            first = scan(route, tmp, tmp)
            self.assertIn(("Svc.cs", 1, "PATH_TRAVERSAL"), first)
            svc.write_text("public class Svc { public string Q(string id) { return File.ReadAllText(\"/d/\" + Path.GetFileName(id)); } }\n",
                           encoding="utf-8")
            st = svc.stat()
            os.utime(svc, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            crossfile.reset()
            cs_xfile.reset()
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
                print(f"[{tag}] {name} {'file' if per_file else 'dir '} missed={sorted(exp - act)} extra={sorted(act - exp)}", flush=True)
    else:
        unittest.main()
