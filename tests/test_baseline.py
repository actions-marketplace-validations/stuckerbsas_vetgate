"""Baseline mode (vetgate/baseline.py and the CLI flags)."""
import json
from pathlib import Path

from vetgate import baseline
from vetgate.cli import build_parser, run

SRC = 'const { exec } = require("child_process");\napp.get("/x", (req, res) => { exec(req.query.cmd); });\n'


def _scan(tmp: Path, *extra: str):
    return run(build_parser().parse_args([str(tmp), "--focus", "all", *extra]))


def test_baseline_hides_old_and_survives_shift(tmp_path):
    src = tmp_path / "app.js"
    src.write_text(SRC, encoding="utf-8")
    report, code = _scan(tmp_path)
    assert code == 1 and report["total_findings"] > 0
    report, code = _scan(tmp_path, "--write-baseline")
    assert code == 0
    data = (tmp_path / baseline.DEFAULT_NAME).read_text(encoding="utf-8")
    assert "exec" not in data and all(len(h) == 64 for h in json.loads(data)["fingerprints"])

    src.write_text("// header\n\n" + SRC.replace("(req, res) =>", "(req,  res) =>"), encoding="utf-8")
    report, code = _scan(tmp_path)
    assert code == 0 and report["total_findings"] == 0 and report["baseline_hidden"] > 0

    report, code = _scan(tmp_path, "--no-baseline")
    assert code == 1

    src.write_text(SRC + 'app.get("/y", (req, res) => { exec(req.query.other); });\n', encoding="utf-8")
    report, code = _scan(tmp_path)
    assert code == 1 and all(f["line"] == 3 for r in report["results"] for f in r["findings"])


def test_occurrence_index_counts_duplicates(tmp_path):
    f = tmp_path / "a.js"
    f.write_text("x\nx\n", encoding="utf-8")
    finds = [{"file": str(f), "line": 1, "rule": "R"}, {"file": str(f), "line": 2, "rule": "R"}]
    fps = baseline.fingerprints(finds, tmp_path)
    assert fps[0] != fps[1]
    new, hidden = baseline.filter_new(finds, {fps[0]}, tmp_path)
    assert hidden == 1 and new == [finds[1]]
