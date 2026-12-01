"""Findings log: stable identity, honest fixed, explicit marks, language."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from vetgate import feedback
from vetgate.core import finalize
from vetgate.languages import for_path

CODE = ("using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\n"
        "public class C : ControllerBase {\n"
        "  [HttpPost] public void A([FromQuery] string t) { Process.Start(t); }\n}\n")


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("VETGATE_NO_LOG", raising=False)


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd, check=True,
                   capture_output=True)


def _findings(path):
    src = path.read_bytes()
    return finalize(path, for_path(path).analyze(path, src, ["security"], {})[0], "medium", src)


def _repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Ctl.cs").write_text(CODE, encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def test_worktree_and_main_share_identity(tmp_path):
    repo = _repo(tmp_path)
    wt = repo / ".runner-wt" / "x"
    _git(repo, "worktree", "add", "-q", str(wt))
    a, b = feedback.repo_info(repo / "src" / "Ctl.cs"), feedback.repo_info(wt / "src" / "Ctl.cs")
    assert a["repo"] and a["repo"] == b["repo"] and len(a["repo"]) == 12
    assert a["rel"] == b["rel"] == "src/Ctl.cs"
    f = _findings(wt / "src" / "Ctl.cs")
    assert f
    feedback.log_findings(f)
    feedback.log_findings(_findings(repo / "src" / "Ctl.cs"))  # same case from the main checkout: not logged twice
    recs = feedback._load()
    assert len(recs) == 1 and recs[0]["language"] == "csharp" and recs[0]["rel"] == "src/Ctl.cs"
    assert recs[0]["vetgate_version"] and len(recs[0]["id"]) == 8
    # worktree deleted: the record is re-checked in the main checkout instead of becoming file_gone
    _git(repo, "worktree", "remove", "--force", str(wt))
    assert feedback.resolve() == {"open": 1}


def test_old_records_still_load_and_resolve(tmp_path):
    p = tmp_path / "Ctl.cs"
    p.write_text(CODE, encoding="utf-8")
    f = _findings(p)[0]
    old = {"ts": 1, "file": str(p.resolve()), "line": f["line"], "rule": f["rule"], "severity": f["severity"],
           "language": None, "line_hash": feedback._line_hash(p, f["line"]), "outcome": "open", "snippet": ""}
    feedback.home().mkdir(parents=True)
    feedback.log_path().write_text(json.dumps(old) + "\n", encoding="utf-8")
    recs = feedback._load()
    assert len(recs) == 1 and "repo" not in recs[0] and recs[0]["id"]
    assert feedback.resolve() == {"open": 1}
    assert feedback._load()[0]["language"] == "csharp"


def test_fixed_needs_an_edited_line(tmp_path):
    p = tmp_path / "Ctl.cs"
    p.write_text(CODE, encoding="utf-8")
    feedback.log_findings(_findings(p))
    # finding gone but the line is unchanged (rules changed): rule_changed, not fixed, not exported
    feedback.log_findings([], scanned=p, current=[])
    assert [r["outcome"] for r in feedback._load()] == ["rule_changed"]
    assert feedback.export_dataset(tmp_path / "d.jsonl") == 0
    # now really edit the line
    feedback.log_path().unlink()
    feedback.log_findings(_findings(p))
    p.write_text(CODE.replace("Process.Start(t);", "/* removed */"), encoding="utf-8")
    feedback.log_findings([], scanned=p, current=[])
    r = feedback._load()[0]
    assert r["outcome"] == "fixed" and r["verified"]
    assert feedback.export_dataset(tmp_path / "d.jsonl") == 1
    row = json.loads((tmp_path / "d.jsonl").read_text(encoding="utf-8"))
    assert (row["label"], row["label_strength"], row["language"]) == (1, "weak", "csharp")


def test_other_checkout_never_fixes(tmp_path):
    repo = _repo(tmp_path)
    wt = repo / ".runner-wt" / "x"
    _git(repo, "worktree", "add", "-q", str(wt))
    w = wt / "src" / "Ctl.cs"
    w.write_text(CODE.replace("Process.Start(t);", "Process.Start(t); var z = 1;"), encoding="utf-8")
    feedback.log_findings(_findings(w))
    # the main checkout does not contain that line: no evidence of a fix there
    feedback.log_findings([], scanned=repo / "src" / "Ctl.cs", current=[])
    assert feedback._load()[0]["outcome"] == "open"


def test_legacy_fixed_is_unverified(tmp_path):
    p = tmp_path / "Ctl.cs"
    p.write_text(CODE, encoding="utf-8")
    feedback.log_findings(_findings(p))
    r = feedback._load()[0]
    ev = {"event": "resolved", "ts": 2, "file": r["file"], "rule": r["rule"], "line_hash": r["line_hash"],
          "outcome": "fixed"}
    with feedback.log_path().open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(ev) + "\n")
    assert feedback._load()[0]["outcome"] == "unverified"
    assert feedback.export_dataset(tmp_path / "d.jsonl") == 0
    assert feedback.resolve() == {"open": 1}  # still reported: re-opened


def test_mark_by_line_and_id_overrides(tmp_path, capsys):
    p = tmp_path / "Ctl.cs"
    p.write_text(CODE, encoding="utf-8")
    f = _findings(p)
    feedback.log_findings(f)
    rid = feedback._load()[0]["id"]
    assert feedback.main_mark(["fp", f"{p}:{f[0]['line']}", "--reason", "validated upstream"]) == 0
    r = feedback._load()[0]
    assert r["mark"] == "fp" and r["mark_reason"] == "validated upstream" and r["outcome"] == "open"
    feedback.main_feedback(["--list"])
    assert rid in capsys.readouterr().out
    # an explicit tp beats an automatic suppressed outcome; later mark wins
    assert feedback.main_mark(["tp", rid]) == 0
    out = tmp_path / "d.jsonl"
    assert feedback.export_dataset(out) == 1
    row = json.loads(out.read_text(encoding="utf-8"))
    assert (row["label"], row["label_strength"]) == (1, "strong")
    assert feedback.main_mark(["fp", "zzzzzzzz"]) == 2
    # marks survive a resolve() rewrite
    feedback.resolve()
    assert feedback._load()[0]["mark"] == "tp"
    assert feedback.stats(feedback._load())["marked"] == {"fp": 0, "tp": 1}
