"""Tests for training/build_dataset.py on tiny synthetic inputs (no CodeQL checkout, no real case log)."""
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("build_dataset", Path(__file__).resolve().parent.parent / "training" / "build_dataset.py")
bd = importlib.util.module_from_spec(SPEC)
sys.modules["build_dataset"] = bd
SPEC.loader.exec_module(bd)

FAKE_TOKEN = "ghp_" + "A1b2C3d4E5" * 3 + "Zz9Yx8"      # built at runtime: the literal never sits in the repo
JS_REL, CS_REL = "javascript/ql/test/query-tests/Security", "csharp/ql/test/query-tests/Security Features"


def make_checkout(tmp_path: Path, with_secret: bool = False) -> tuple[Path, list[dict]]:
    """A fake CodeQL checkout: one unit CWE-089/u with an SqlInjection.expected and a test file."""
    root = tmp_path / "cq"
    unit = root / JS_REL / "CWE-089" / "u"
    unit.mkdir(parents=True)
    (unit / "SqlInjection.expected").write_text(
        "#select\n| t.js:3:3:3:9 | x | t.js:2:1:2:2 | y | msg |\n| t.js:60:3:60:9 | x | t.js:2:1:2:2 | y | msg |\n"
        "edges\n| t.js:9:9:9:9 | a | b |\n", encoding="utf-8")
    lines = ["// header", "var q = req.body;"]
    lines.append("db.query(q);")                                              # 3: expected alert (exact)
    lines.append("db.query(q); // OK - parameterised")                          # 4: safe marker, near an alert
    lines += [f"x{i} = {i};" for i in range(5, 24)]                            # 5..23 filler
    lines.append("db.query(q); // OK - validated first")                        # 24: safe marker, far (>10)
    lines.append("db.query(q); // $ SPURIOUS: Alert")                           # 25: spurious (strong fp)
    lines.append("db.query(q); // $ SPURIOUS: Alert - but it should be reported")  # 26: doubtful note: skipped
    lines.append("db.query(q);")                                                # 27: plain, 24+ from alerts: weak fp
    lines += [f"y{i} = {i};" for i in range(28, 60)]
    lines.append("db.query(q);")                                                # 60: expected alert
    lines.append("db.query(q);")                                                # 61: within tolerance of 60 -> weak tp
    if with_secret:
        lines[10] = f'var cfg = "{FAKE_TOKEN}"; // near line 3? no, far; line 11'
        lines[22] = f'var other = "{FAKE_TOKEN}";'                              # inside the window of line 24
    f = unit / "t.js"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    findings = [{"file": str(f), "rule": "SQL_INJ", "line": ln, "severity": "high", "language": "nodejs",
                 "source": "s", "guard": "g", "sink": "k"} for ln in (3, 4, 24, 25, 26, 27, 60, 61)]
    findings.append({**findings[0], "rule": "XSS_RAW_HTML", "line": 3})        # a rule not mapped in this unit
    return root, findings


def run_codeql(tmp_path, **kw):
    root, findings = make_checkout(tmp_path, **kw)
    return bd.build_codeql(root, JS_REL, CS_REL, 3, scan=lambda files: findings)


def by_line(rows):
    return {int(r["ref"].rsplit(":", 1)[1]): r for r in rows}


# ---- codeql ------------------------------------------------------------------------------------------------------

def test_codeql_labels_and_buckets(tmp_path):
    rows, report = run_codeql(tmp_path)
    lab = by_line(rows)
    assert (lab[3]["label"], lab[3]["label_strength"], lab[3]["bucket"]) == ("tp", "strong", "tp_expected_exact")
    assert (lab[60]["label"], lab[60]["label_strength"]) == ("tp", "strong")
    assert (lab[61]["label"], lab[61]["label_strength"], lab[61]["bucket"]) == ("tp", "weak", "tp_expected_near")
    assert (lab[25]["label"], lab[25]["label_strength"], lab[25]["bucket"]) == ("fp", "strong", "fp_spurious_marker")
    assert (lab[24]["label"], lab[24]["label_strength"], lab[24]["bucket"]) == ("fp", "strong", "fp_safe_marker_far")
    assert (lab[27]["label"], lab[27]["label_strength"], lab[27]["bucket"]) == ("fp", "weak", "fp_weak_far_from_alerts")
    # safe marker right next to an expected alert is a conflict, not a label; a doubtful SPURIOUS note is skipped
    assert 4 not in lab and 26 not in lab
    b = report["buckets"]
    assert b["skip_safe_marker_near_alert"] == 1 and b["skip_spurious_note_doubtful"] == 1
    assert b["skip_rule_not_mapped_here"] == 1


def test_codeql_fp_needs_evidence(tmp_path):
    """Without a marker, an unmatched finding close to an expected alert is never labeled fp."""
    root, findings = make_checkout(tmp_path)
    findings = [f for f in findings if f["line"] == 61 or f["line"] == 3]
    f = Path(findings[0]["file"])
    text = f.read_text(encoding="utf-8").splitlines()
    text.insert(10, "db.query(q);")                          # a plain finding line 11, 8 lines from the alert at 3
    f.write_text("\n".join(text) + "\n", encoding="utf-8")
    extra = {**findings[0], "line": 11}
    rows, report = bd.build_codeql(root, JS_REL, CS_REL, 3, scan=lambda files: findings + [extra])
    assert 11 not in by_line(rows)
    assert report["buckets"]["skip_unmatched_near_alert"] == 1


def test_codeql_file_without_alerts_is_not_fp(tmp_path):
    root, findings = make_checkout(tmp_path)
    unit = root / JS_REL / "CWE-089" / "u"
    other = unit / "clean.js"
    other.write_text("var a = 1;\ndb.query(a);\nvar b = 2;\n", encoding="utf-8")
    extra = {**findings[0], "file": str(other), "line": 2}
    rows, report = bd.build_codeql(root, JS_REL, CS_REL, 3, scan=lambda files: findings + [extra])
    assert not any(r["ref"].endswith("clean.js:2") for r in rows)
    assert report["buckets"]["skip_file_without_alerts"] == 1


def test_codeql_headerless_expected_is_parsed(tmp_path):
    exp = tmp_path / "X.expected"
    exp.write_text("| a.js:7:1:7:5 | msg |\n| b.js:2:1:2:5 | msg |\n", encoding="utf-8")
    assert bd.parse_expected(exp, bd.JS_EXT) == {("a.js", 7), ("b.js", 2)}


def test_codeql_repo_is_query_family_and_examples_valid(tmp_path):
    rows, _ = run_codeql(tmp_path)
    assert rows and {r["repo"] for r in rows} == {"codeql-js/CWE-089/u"}
    for r in rows:
        assert bd.validate(r) == [], r
        assert r["origin"] == "codeql" and r["language"] == "nodejs"
        assert 1 <= r["line"] <= len(r["code"].splitlines())
        assert r["code"].splitlines()[r["line"] - 1].startswith("db.query")


def test_secret_never_reaches_output(tmp_path):
    rows, _ = run_codeql(tmp_path, with_secret=True)
    out = tmp_path / "o" / "x.jsonl"
    bd.write_jsonl(out, rows)
    text = out.read_text(encoding="utf-8")
    assert FAKE_TOKEN not in text and "ghp_" not in text and "A1b2C3d4E5" not in text
    assert "<line redacted>" in text or "<redacted>" in text


def test_dirty_code_is_refused(tmp_path):
    ex = bd.make_example("SQL_INJ", "nodejs", "high", f'x = "{FAKE_TOKEN}"\ny', 2, "tp", "strong", "codeql", "r")
    assert bd.validate(ex) and not bd.snippet_is_clean(ex["code"])
    with pytest.raises(ValueError):
        bd.write_jsonl(tmp_path / "bad.jsonl", [ex])


def test_secret_rules_have_no_snippet(tmp_path):
    f = tmp_path / "a.js"
    f.write_text("var a = 1;\nvar k = 2;\n", encoding="utf-8")
    drops = Counter()
    assert bd.window_for(f, 2, "HARDCODED_SECRET", drops) is None
    assert drops["no_snippet_policy"] == 1


# ---- dedupe ------------------------------------------------------------------------------------------------------

def _ex(code="a\nb", label="tp", strength="strong", repo="r", rule="SQL_INJ"):
    return bd.make_example(rule, "nodejs", "high", code, 1, label, strength, "codeql", repo)


def test_dedupe_same_repo_rule_code():
    drops = Counter()
    out = bd.dedupe([_ex(), _ex(), _ex(repo="other"), _ex(rule="CMD_INJ"), _ex(code="c\nd")], drops)
    assert len(out) == 4 and drops["duplicate"] == 1


def test_dedupe_stronger_label_wins_and_conflicts_drop():
    drops = Counter()
    out = bd.dedupe([_ex(strength="weak", label="fp"), _ex(strength="strong", label="tp")], drops)
    assert [(e["label"], e["label_strength"]) for e in out] == [("tp", "strong")]
    out = bd.dedupe([_ex(label="tp"), _ex(label="fp")], drops)
    assert out == [] and drops["label_conflict"] == 1


# ---- calibration -------------------------------------------------------------------------------------------------

def make_calib(tmp_path: Path):
    repos = tmp_path / "repos"
    calib = tmp_path / "calib"
    calib.mkdir()
    for name, rel in (("juice-shop", "routes/a.js"), ("ghost-prod", "core/b.js"), ("juice-shop-fork", "c.js")):
        p = repos / name / rel
        p.parent.mkdir(parents=True)
        p.write_text("function f(req) {\n  return eval(req.body.x);\n}\n", encoding="utf-8")
        data = {"results": [{"file": str(p), "language": "nodejs", "findings": [
            {"file": str(p), "rule": "CODE_INJECTION", "line": 2, "severity": "high", "language": "nodejs",
             "source": "req", "guard": "none", "sink": "eval"}]}]}
        (calib / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
    return calib, repos


def test_calibration_never_labels_production_repos(tmp_path):
    calib, repos = make_calib(tmp_path)
    labeled, unlabeled, report = bd.build_calibration(calib, ["juice-shop", "DVWA"], repos)
    assert [e["repo"] for e in labeled] == ["juice-shop"]
    assert labeled[0]["label"] == "tp" and labeled[0]["label_strength"] == "weak"
    assert {e["repo"] for e in unlabeled} == {"ghost-prod", "juice-shop-fork"}   # exact names, not substrings
    assert all(e["label"] is None and e["label_strength"] is None for e in unlabeled)
    assert report["vulnerable_apps_not_in_dir"] == ["DVWA"]
    for e in labeled + unlabeled:
        assert bd.validate(e, allow_unlabeled=True) == []


# ---- caselog -----------------------------------------------------------------------------------------------------

def test_caselog_only_explicit_marks_are_strong(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("VETGATE_HOME", str(home))
    snippet = "\n".join(["a", "b", "c", "db.query(q);", "d"])

    def rec(rule, line, outcome="open", **extra):
        return {"ts": 1, "file": str(tmp_path / "f.js"), "repo": "abc123", "rel": "f.js", "line": line, "rule": rule,
                "severity": "high", "language": "nodejs", "line_hash": f"h{rule}{line}", "outcome": outcome,
                "snippet": snippet, "source": "s", "guard": "g", **extra}

    events = [rec("SQL_INJ", 4), rec("CMD_INJ", 4), rec("XSS_RAW_HTML", 4, "suppressed"),
              {"event": "mark", "ts": 2, "id": None, "file": str(tmp_path / "f.js"), "rel": "f.js", "repo": "abc123",
               "rule": "SQL_INJ", "line_hash": "hSQL_INJ4", "label": "fp", "reason": "validated"}]
    (home / "findings.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    before = (home / "findings.jsonl").read_bytes()
    rows, report = bd.build_caselog()
    assert [(r["rule"], r["label"], r["label_strength"], r["origin"]) for r in rows] == [("SQL_INJ", "fp", "strong", "mark")]
    assert rows[0]["repo"] == "abc123" and rows[0]["line"] == 4 and bd.validate(rows[0]) == []
    rows, _ = bd.build_caselog(include_weak=True)
    assert {(r["rule"], r["origin"]) for r in rows} == {("SQL_INJ", "mark"), ("XSS_RAW_HTML", "caselog-auto")}
    assert (home / "findings.jsonl").read_bytes() == before        # the log is never rewritten


# ---- split -------------------------------------------------------------------------------------------------------

def make_labeled(out: Path, repos: dict[str, int]) -> None:
    rows = []
    for repo, n in repos.items():
        for i in range(n):
            rows.append(bd.make_example("SQL_INJ", "nodejs", "high", f"line a\nline {repo} {i}\nline c", 2,
                                        "tp" if i % 3 else "fp", "strong", "calibration", repo, ref=f"{repo}/{i}"))
    bd.write_jsonl(out / "labeled" / "x.jsonl", rows)


def read_split(out: Path, name: str) -> list[dict]:
    return bd.read_jsonl(out / "splits" / f"{name}.jsonl")


def test_split_by_repo_no_leakage_and_deterministic(tmp_path):
    out = tmp_path / "d"
    make_labeled(out, {f"repo{i}": 5 + i for i in range(20)})
    rep = bd.do_split(out, seed=1)
    parts = {n: read_split(out, n) for n in ("train", "validation", "test")}
    assert sum(len(v) for v in parts.values()) == sum(5 + i for i in range(20)) == rep["train"] + rep["validation"] + rep["test"]
    repos = {n: {e["repo"] for e in v} for n, v in parts.items()}
    assert not (repos["train"] & repos["validation"]) and not (repos["train"] & repos["test"]) \
        and not (repos["validation"] & repos["test"])
    assert all(parts[n] for n in parts)
    snapshot = {n: (out / "splits" / f"{n}.jsonl").read_bytes() for n in parts}
    out2 = tmp_path / "d2"
    make_labeled(out2, {f"repo{i}": 5 + i for i in range(20)})
    bd.do_split(out2, seed=1)
    assert {n: (out2 / "splits" / f"{n}.jsonl").read_bytes() for n in parts} == snapshot


def test_split_test_set_is_frozen(tmp_path):
    out = tmp_path / "d"
    make_labeled(out, {f"repo{i}": 6 for i in range(15)})
    bd.do_split(out, seed=3)
    test_bytes = (out / "splits" / "test.jsonl").read_bytes()
    test_repos = {e["repo"] for e in read_split(out, "test")}
    # more data arrives: extra examples for an existing test repo and brand-new repos
    make_labeled(out, {**{f"repo{i}": 9 for i in range(15)}, **{f"new{i}": 7 for i in range(6)}})
    rep = bd.do_split(out, seed=3)
    assert (out / "splits" / "test.jsonl").read_bytes() == test_bytes
    assert rep["test_was_frozen"] and rep["new_examples_in_frozen_test_repos_ignored"] > 0
    train_val = {e["repo"] for n in ("train", "validation") for e in read_split(out, n)}
    assert not (train_val & test_repos)
    assert {e["repo"] for e in read_split(out, "test")} == test_repos


# ---- stats -------------------------------------------------------------------------------------------------------

def test_stats_reports_gap(tmp_path):
    out = tmp_path / "d"
    make_labeled(out, {"a": 10, "b": 10})
    md = bd.make_stats(out, ["SQL_INJ", "CMD_INJ"])
    assert "By origin" in md and "Gap to the README targets" in md
    assert "20 / 3000" in md and "SQL_INJ: 20" in md and "CMD_INJ: 0" in md
