""".vetgate.toml loading (vetgate/config.py) and its use by the CLI."""
from pathlib import Path

from vetgate import config
from vetgate.cli import build_parser, run

LONG_JS = "function big(a) {\n" + "".join(f"  a = a + {i};\n" for i in range(90)) + "  return a;\n}\nbig(1);\n"


def _write(tmp_path: Path, toml: str) -> None:
    (tmp_path / ".vetgate.toml").write_text(toml, encoding="utf-8")
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "big.js").write_text(LONG_JS, encoding="utf-8")
    (tmp_path / "legacy").mkdir(exist_ok=True)
    (tmp_path / "legacy" / "old.js").write_text(LONG_JS, encoding="utf-8")


def _rules(tmp_path, *argv):
    report, _ = run(build_parser().parse_args([str(tmp_path), *argv]))
    return {(Path(f["file"]).name, f["rule"], f["severity"]) for r in report["results"] for f in r["findings"]}, report


def test_parse_warns_on_unknown_keys(capsys):
    cfg = config.parse({"focus": ["quality", "nope"], "bogus": 1, "min_severity": "x",
                        "thresholds": {"overlong_method_lines": 10, "other": 3, "grab_bag_max": "a"},
                        "severity": {"ENDPOINT_NO_AUTH": "medium", "X": "huge"}})
    err = capsys.readouterr().err
    assert "bogus" in err and "nope" in err and "other" in err and "grab_bag_max" in err and "'X'" in err
    assert cfg == {"focus": ["quality"], "thresholds": {"overlong_method_lines": 10},
                   "severity": {"ENDPOINT_NO_AUTH": "medium"}}


def test_config_applies_focus_exclude_and_thresholds(tmp_path):
    _write(tmp_path, 'focus = ["quality"]\nexclude = ["legacy/**"]\n[thresholds]\noverlong_method_lines = 200\n')
    rules, report = _rules(tmp_path)
    assert report["focus"] == ["quality"]
    assert not any(name == "old.js" for name, _, _ in rules)
    assert not any(rule == "OVERLONG_METHOD" for _, rule, _ in rules)


def test_deprecated_branch_threshold_warns(capsys):
    cfg = config.parse({"thresholds": {"overlong_method_branches": 15, "max_cyclomatic_complexity": 20}})
    assert "deprecated" in capsys.readouterr().err
    assert cfg == {"thresholds": {"max_cyclomatic_complexity": 20}}


def test_php_pack_honours_thresholds():
    from vetgate import languages
    php = languages.get("php")
    src = ("<?php\nfunction big($a) {\n" + "".join(f"    $a = $a + {i};\n" for i in range(30)) + "    return $a;\n}\n").encode()

    def rules(th):
        return {f["rule"] for f in php.analyze(Path("a.php"), src, ["quality"], {"thresholds": th})[0]}
    assert not {"OVERLONG_METHOD", "OVERLONG_FILE"} & rules({})
    assert {"OVERLONG_METHOD", "OVERLONG_FILE"} <= rules({"overlong_method_lines": 20, "overlong_file_lines": 20})


def test_thresholds_single_source_of_truth():
    from vetgate import thresholds
    root = Path(__file__).resolve().parents[1]
    example = config.load(root / "docs" / "vetgate.example.toml")
    assert example["thresholds"] == thresholds.DEFAULTS
    assert set(config.THRESHOLDS) == set(thresholds.DEFAULTS)


def test_cli_flags_override_config(tmp_path):
    _write(tmp_path, 'focus = ["security"]\n[severity]\nOVERLONG_METHOD = "high"\n')
    rules, _ = _rules(tmp_path, "--focus", "quality")
    assert ("big.js", "OVERLONG_METHOD", "high") in rules
    rules, _ = _rules(tmp_path, "--focus", "quality", "--no-config")
    assert ("big.js", "OVERLONG_METHOD", "low") in rules
    assert ("old.js", "OVERLONG_METHOD", "low") in rules


def test_explicit_config_file_and_disable(tmp_path):
    _write(tmp_path, "")
    other = tmp_path / "other.toml"
    other.write_text('focus = ["quality"]\ndisable = ["OVERLONG_METHOD"]\n', encoding="utf-8")
    rules, _ = _rules(tmp_path, "--config", str(other))
    assert not any(rule == "OVERLONG_METHOD" for _, rule, _ in rules)


def test_bad_toml_does_not_crash(tmp_path, capsys):
    _write(tmp_path, "focus = [\n")
    _rules(tmp_path, "--focus", "quality")
    assert "cannot read" in capsys.readouterr().err
