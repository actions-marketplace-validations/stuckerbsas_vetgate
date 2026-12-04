"""The public benchmark: manifest integrity, scorer matching logic, and a guard against credential-shaped strings."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmark"
pytestmark = pytest.mark.skipif(not (BENCH / "manifest.jsonl").exists(),
                                reason="benchmark/ is not part of the sdist or wheel")

LANGUAGES = {"csharp", "javascript", "php", "sql", "github-actions", "config"}
REQUIRED = {"id": str, "language": str, "cwe": str, "category": str, "label": str, "files": list,
            "locations": list, "vetgate_rule": str, "set": str, "multi_file": bool}


def _load_score():
    spec = importlib.util.spec_from_file_location("benchmark_score", BENCH / "score.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def score():
    return _load_score()


@pytest.fixture(scope="module")
def manifest(score):
    return score.load_manifest(BENCH / "manifest.jsonl")


# ----------------------------------------------------------------------------- manifest

def test_manifest_schema(manifest):
    assert len(manifest) >= 800
    for c in manifest:
        for key, typ in REQUIRED.items():
            assert key in c, f"{c.get('id')}: missing {key}"
            assert isinstance(c[key], typ), f"{c['id']}: {key} must be {typ.__name__}"
        assert re.fullmatch(r"CWE-[1-9]\d*", c["cwe"]), c["id"]
        assert c["label"] in ("vulnerable", "safe"), c["id"]
        assert c["language"] in LANGUAGES, c["id"]
        assert c["files"], f"{c['id']}: no files"
        assert c["multi_file"] == (len(c["files"]) > 1), c["id"]
        assert c["category"].strip(), c["id"]
        for alt in c.get("cwe_alt", []):
            assert re.fullmatch(r"CWE-[1-9]\d*", alt), c["id"]
        if c["label"] == "safe":
            assert c["locations"] == [], f"{c['id']}: a safe case has no sink location"
        for loc in c["locations"]:
            assert set(loc) == {"file", "line"} and loc["file"] in c["files"] and loc["line"] >= 1, c["id"]


def test_ids_unique_and_match_folders(manifest):
    ids = [c["id"] for c in manifest]
    assert len(ids) == len(set(ids))
    on_disk = {p.name for lang in (BENCH / "cases").iterdir() for p in lang.iterdir()}
    assert on_disk == set(ids), "cases/ and manifest.jsonl disagree"
    for c in manifest:
        assert (BENCH / "cases" / c["language"] / c["id"]).is_dir(), c["id"]


def test_listed_files_exist_and_nothing_unlisted(manifest):
    for c in manifest:
        root = BENCH / "cases" / c["language"] / c["id"]
        listed = set(c["files"])
        actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        assert listed == actual, f"{c['id']}: files differ from disk"
        for f in listed:
            assert (root / f).stat().st_size > 0 or f.endswith(".gitkeep"), f"{c['id']}: empty file {f}"


def test_locations_point_inside_the_file(manifest):
    for c in manifest:
        for loc in c["locations"]:
            text = (BENCH / "cases" / c["language"] / c["id"] / loc["file"]).read_text(encoding="utf-8", errors="replace")
            assert loc["line"] <= len(text.splitlines()), f"{c['id']}: line {loc['line']} past end of {loc['file']}"


def test_no_git_folders_in_cases():
    assert not [p for p in (BENCH / "cases").rglob(".git")], "case folders must not carry .git (the runner adds it)"


def test_cwe_map_agrees_with_manifest(manifest):
    cmap = json.loads((BENCH / "cwe_map.json").read_text(encoding="utf-8"))
    assert cmap["source"]
    for c in manifest:
        entry = cmap["rules"][c["vetgate_rule"]]
        assert entry["cwe"] == c["cwe"] and entry["category"] == c["category"], c["id"]
    assert set(cmap["rules"]) == {c["vetgate_rule"] for c in manifest}, "cwe_map has unused or missing rules"


def test_every_category_has_both_labels(manifest):
    seen = {}
    for c in manifest:
        seen.setdefault(c["category"], set()).add(c["label"])
    for cat, labels in seen.items():
        if cat != "Hardcoded credentials":  # most provider-format secret cases were dropped on purpose
            assert labels == {"vulnerable", "safe"}, cat


# ----------------------------------------------------------------------------- secrets guard

def _secret_patterns():
    from vetgate.languages.config import KNOWN_TOKENS
    from vetgate.languages.csharp.security import SECRET_PATTERNS
    from vetgate.languages.nodejs.security import PROVIDER_PATTERNS
    pats = [r for _, r in PROVIDER_PATTERNS] + [r for _, r in KNOWN_TOKENS]
    pats += [r for name, r in SECRET_PATTERNS if "connection string" not in name]  # fake DB passwords are legitimate
    pats += [re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
             re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
             re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*[A-Za-z0-9+/=]{40,}"),
             re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}")]
    return pats


def test_no_provider_format_secrets_in_cases():
    pats = _secret_patterns()
    hits = []
    for p in (BENCH / "cases").rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            hits += [f"{p.relative_to(BENCH)}: {m.group(0)[:30]}" for rx in pats for m in [rx.search(text)] if m]
    assert not hits, "credential-shaped strings (GitHub push protection would block them):\n" + "\n".join(hits)


def test_secret_guard_catches_known_shapes():
    """The guard itself must fire on a fabricated shape (built at run time, never stored as one string)."""
    fake = "gh" + "p_" + "A" * 36
    assert any(rx.search(fake) for rx in _secret_patterns())


# ----------------------------------------------------------------------------- scorer

def _case(cid, label, cwe="CWE-89", lang="php", **extra):
    return {"id": cid, "language": lang, "cwe": cwe, "category": "SQL injection", "label": label,
            "files": ["a.php"], "locations": [], "vetgate_rule": "X", "set": "t", "multi_file": False, **extra}


def _sarif(results, rules=None, tool="faketool"):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules or []}}, "results": results}]}


def _res(rule, case, level="warning", line=3, name="a.php"):
    r = {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"src/cases/php/{case}/{name}"},
                                                              "region": {"startLine": line}}}]}
    if level:
        r["level"] = level
    return r


def _run(score, cases, doc, rule_map=None, min_level="warning", cwe_map=None):
    findings = score.parse_sarif(doc)
    return score.score(cases, findings, cwe_map or {"rules": {}, "aliases": []}, rule_map or {}, min_level, "faketool")["cases"]


def test_cwe_tag_match_codeql_and_semgrep_styles(score):
    cases = [_case("c1", "vulnerable"), _case("c2", "vulnerable")]
    rules = [{"id": "js/sql-injection", "properties": {"tags": ["security", "external/cwe/cwe-089"]}},
             {"id": "semgrep.sqli", "properties": {"tags": ["CWE-89: Improper Neutralization of Special Elements"]}}]
    out = _run(score, cases, _sarif([_res("js/sql-injection", "c1"), _res("semgrep.sqli", "c2")], rules))
    assert out["c1"]["outcome"] == "TP" and out["c2"]["outcome"] == "TP"


def test_wrong_cwe_is_not_a_detection(score):
    rules = [{"id": "xss", "properties": {"tags": ["external/cwe/cwe-079"]}}]
    out = _run(score, [_case("c1", "vulnerable")], _sarif([_res("xss", "c1")], rules))
    assert out["c1"]["outcome"] == "FN"


def test_rule_map_match(score, tmp_path):
    cases = [_case("c1", "vulnerable")]
    doc = _sarif([_res("my-sqli-rule", "c1")], [{"id": "my-sqli-rule"}])
    assert _run(score, cases, doc)["c1"]["outcome"] == "FN"
    rm = tmp_path / "map.txt"
    rm.write_text("# comment\nmy-sqli-rule = CWE-089\nother=CWE-79,CWE-80\n", encoding="utf-8")
    parsed = score.load_rule_map(rm)
    assert parsed["my-sqli-rule"] == {"CWE-89"} and parsed["other"] == {"CWE-79", "CWE-80"}
    assert _run(score, cases, doc, rule_map=parsed)["c1"]["outcome"] == "TP"


def test_min_level(score):
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    cases = [_case("c1", "vulnerable")]
    note = _sarif([_res("r", "c1", level="note")], rules)
    assert _run(score, cases, note)["c1"]["outcome"] == "FN"
    assert _run(score, cases, note, min_level="note")["c1"]["outcome"] == "TP"
    assert _run(score, cases, note)["c1"]["outcome_any_level"] == "TP"
    assert _run(score, cases, _sarif([_res("r", "c1", level="error")], rules), min_level="error")["c1"]["outcome"] == "TP"
    assert _run(score, cases, _sarif([_res("r", "c1", level="warning")], rules), min_level="error")["c1"]["outcome"] == "FN"


def test_level_falls_back_to_rule_default_then_warning(score):
    cases = [_case("c1", "vulnerable")]
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}, "defaultConfiguration": {"level": "note"}}]
    assert _run(score, cases, _sarif([_res("r", "c1", level=None)], rules))["c1"]["outcome"] == "FN"
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    assert _run(score, cases, _sarif([_res("r", "c1", level=None)], rules))["c1"]["outcome"] == "TP"


def test_safe_case_false_alarm_only_for_its_own_cwe(score):
    cases = [_case("s1", "safe"), _case("s2", "safe"), _case("s3", "safe")]
    rules = [{"id": "sqli", "properties": {"tags": ["CWE-89"]}}, {"id": "xss", "properties": {"tags": ["CWE-79"]}}]
    out = _run(score, cases, _sarif([_res("sqli", "s1"), _res("xss", "s2")], rules))
    assert out["s1"]["outcome"] == "FP" and out["s2"]["outcome"] == "TN" and out["s3"]["outcome"] == "TN"


def test_findings_in_other_cases_do_not_leak(score):
    cases = [_case("c1", "vulnerable"), _case("c2", "safe")]
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    out = _run(score, cases, _sarif([_res("r", "c1")], rules))
    assert out["c1"]["outcome"] == "TP" and out["c2"]["outcome"] == "TN"


def test_alias_and_case_alternative(score):
    rules = [{"id": "cookie", "properties": {"tags": ["CWE-1004"]}}, {"id": "path", "properties": {"tags": ["CWE-22"]}}]
    cmap = {"rules": {}, "aliases": [["CWE-614", "CWE-1004"]]}
    cases = [_case("c1", "vulnerable", cwe="CWE-614"), _case("c2", "vulnerable", cwe="CWE-434", cwe_alt=["CWE-22"])]
    out = _run(score, cases, _sarif([_res("cookie", "c1"), _res("path", "c2")], rules), cwe_map=cmap)
    assert out["c1"]["outcome"] == "TP" and out["c2"]["outcome"] == "TP"


def test_case_alternative_never_widens_a_false_alarm(score):
    rules = [{"id": "path", "properties": {"tags": ["CWE-22"]}}]
    safe = _case("s1", "safe", cwe="CWE-434", cwe_alt=["CWE-22"])
    assert _run(score, [safe], _sarif([_res("path", "s1")], rules))["s1"]["outcome"] == "TN"


def test_vetgate_builtin_rule_map_applies_only_to_vetgate(score):
    cmap = {"rules": {"SQL_INJ": {"cwe": "CWE-89", "category": "SQL injection"}}, "aliases": []}
    cases = [_case("c1", "vulnerable")]
    mine = _sarif([_res("SQL_INJ", "c1", level="error")], tool="vetgate")
    other = _sarif([_res("SQL_INJ", "c1", level="error")], tool="someone-else")
    assert _run(score, cases, mine, cwe_map=cmap)["c1"]["outcome"] == "TP"
    assert _run(score, cases, other, cwe_map=cmap)["c1"]["outcome"] == "FN"


def test_suppressed_results_are_ignored(score):
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    res = _res("r", "c1")
    res["suppressions"] = [{"kind": "inSource"}]
    assert _run(score, [_case("c1", "vulnerable")], _sarif([res], rules))["c1"]["outcome"] == "FN"


def test_location_check(score):
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    case = _case("c1", "vulnerable", locations=[{"file": "a.php", "line": 10}])
    near = _run(score, [case], _sarif([_res("r", "c1", line=12)], rules))["c1"]
    far = _run(score, [case], _sarif([_res("r", "c1", line=40)], rules))["c1"]
    assert near["located"] is True and far["located"] is False and far["outcome"] == "TP"


def test_split_uri_forms(score):
    ids = {"php-cwe089-01"}
    assert score.split_uri("file:///C:/x/benchmark/cases/php/php-cwe089-01/src/a.php", ids) == ("php-cwe089-01", "src/a.php")
    assert score.split_uri("benchmark\\cases\\php\\php-cwe089-01\\a.php", ids) == ("php-cwe089-01", "a.php")
    assert score.split_uri("a%20b/php-cwe089-01/x.php", ids) == ("php-cwe089-01", "x.php")
    assert score.split_uri("elsewhere/x.php", ids)[0] is None


def test_norm_cwe(score):
    for raw in ("CWE-089", "cwe-89", "external/cwe/cwe-089", "CWE-89: Improper Neutralization", 89, "89"):
        assert score.norm_cwe(raw) == "CWE-89"
    assert score.norm_cwe("owasp-a03") is None


def test_summary_rates_and_compare(score, tmp_path):
    cases = [_case("v1", "vulnerable"), _case("v2", "vulnerable"), _case("s1", "safe"), _case("s2", "safe")]
    rules = [{"id": "r", "properties": {"tags": ["CWE-89"]}}]
    res = score.score(cases, score.parse_sarif(_sarif([_res("r", "v1"), _res("r", "s1")], rules)),
                      {"rules": {}, "aliases": []}, {}, "warning", "faketool")
    t = res["summary"]["total"]
    assert (t["detected"], t["vulnerable"], t["detection_rate"]) == (1, 2, 0.5)
    assert (t["false_alarms"], t["safe"], t["false_alarm_rate"]) == (1, 2, 0.5)
    prev = tmp_path / "prev.json"
    res2 = score.score(cases, score.parse_sarif(_sarif([_res("r", "v1"), _res("r", "v2")], rules)),
                       {"rules": {}, "aliases": []}, {}, "warning", "faketool")
    prev.write_text(json.dumps(res2), encoding="utf-8")
    lines = score.compare(prev, res)
    assert any(l.startswith("v2 ") and "TP -> FN" in l for l in lines)
    assert any(l.startswith("s1 ") and "TN -> FP" in l for l in lines)


def test_cli_sarif_end_to_end_is_deterministic(score, tmp_path):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text("\n".join(json.dumps(c) for c in [_case("v1", "vulnerable"), _case("s1", "safe")]) + "\n", encoding="utf-8")
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps(_sarif([_res("r", "v1")], [{"id": "r", "properties": {"tags": ["CWE-89"]}}])), encoding="utf-8")
    outs = []
    for n in (1, 2):
        j, md = tmp_path / f"o{n}.json", tmp_path / f"o{n}.md"
        rc = score.main(["--manifest", str(manifest), "--cwe-map", str(BENCH / "cwe_map.json"), "--sarif", str(sarif),
                         "--json", str(j), "--report", str(md)])
        assert rc == 0
        outs.append((j.read_text(encoding="utf-8"), md.read_text(encoding="utf-8")))
    assert outs[0] == outs[1]
    data = json.loads(outs[0][0])
    assert data["cases"]["v1"]["outcome"] == "TP" and data["cases"]["s1"]["outcome"] == "TN"
