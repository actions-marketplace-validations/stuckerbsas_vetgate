"""The duplicate-helper brake in a git worktree that lives outside the main checkout (no index of its own)."""
import json
import subprocess
from pathlib import Path

import pytest

from vetgate import dupes as D
from vetgate import dupes_cli
from vetgate import dupes_hook as H

from test_dupes import COPY, HELPER, OTHER, _payload


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_DUPES_HOOK_STATE", str(tmp_path / "state"))
    monkeypatch.delenv("VETGATE_DUPES_LOG", raising=False)
    monkeypatch.delenv("VETGATE_DUPES_HOOK", raising=False)
    r = tmp_path / "repo"
    (r / "src" / "a").mkdir(parents=True)
    (r / "src" / "b").mkdir(parents=True)
    (r / "src" / "a" / "time.js").write_text(HELPER, encoding="utf-8")
    (r / "src" / "a" / "orders.js").write_text(OTHER, encoding="utf-8")
    _git(r, "init", "-q")
    _git(r, "add", "src")
    _git(r, "commit", "-q", "-m", "init")
    s = D.Store(r)
    s.build()
    s.close()
    wt = tmp_path / "elsewhere" / "wt1"                 # outside the repo folder: find_root sees no index above it
    _git(r, "worktree", "add", "-q", "-b", "feat", str(wt))
    (wt / "src" / "b").mkdir()                          # empty in git: not checked out
    return r.resolve(), wt.resolve()


def _snapshot(d: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())}


def _log(r):
    p = r / ".vetgate" / "dupes-log.jsonl"
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.is_file() else []


def test_locate_worktree_uses_main_index(setup):
    r, wt = setup
    loc = D.locate(wt / "src" / "b")
    assert loc.mode == "worktree" and loc.index == r and loc.work == wt
    assert D.locate(r / "src").mode == "local"


def test_copy_of_main_helper_is_denied_in_worktree_and_main_is_not_written(setup):
    r, wt = setup
    db = D.db_path(r).read_bytes()
    reason = H.decide(_payload(wt, "src/b/util.js", COPY))
    assert reason and "formatRelativeTime" in reason and "src/a/time.js:1" in reason
    assert D.db_path(r).read_bytes() == db                         # main index read-only
    assert not (wt / ".vetgate").exists()                         # nothing written into the worktree
    ev = _log(r)
    assert ev[-1]["event"] == "deny" and ev[-1]["wt"] == str(wt) and ev[-1]["file"] == "src/b/util.js"
    assert H.decide(_payload(wt, "src/b/util.js", COPY)) is None  # repeated edit goes through
    assert _log(r)[-1]["event"] == "repeat"


def test_helpers_added_in_worktree_count(setup):
    r, wt = setup
    other2 = OTHER.replace("useOrders", "useInvoices").replace("/api/orders", "/api/invoices2")
    (wt / "src" / "b" / "inv.js").write_text(other2.replace("orders", "invoices"), encoding="utf-8")
    _git(wt, "add", ".")
    _git(wt, "commit", "-q", "-m", "committed helper")              # committed on the worktree branch
    copy = other2.replace("orders", "invoices").replace("useInvoices", "useBills")
    reason = H.decide(_payload(wt, "src/b/bills.js", copy, sid="c1"))
    assert reason and "src/b/inv.js" in reason
    # an untracked helper counts too
    (wt / "src" / "b" / "fresh.js").write_text(COPY.replace("timeAgo", "since"), encoding="utf-8")
    (wt / "src" / "a" / "time.js").unlink()                          # so the main copy does not win
    reason = H.decide(_payload(wt, "src/b/x.js", COPY.replace("timeAgo", "since2"), sid="c2"))
    assert reason and "src/b/fresh.js" in reason


def test_helper_removed_in_worktree_does_not_brake(setup):
    r, wt = setup
    (wt / "src" / "a" / "time.js").unlink()
    _git(wt, "add", "-A")
    _git(wt, "commit", "-q", "-m", "drop helper")
    assert H.decide(_payload(wt, "src/b/util.js", COPY, sid="m1")) is None
    assert _log(r)[-1]["event"] == "pass"


def test_no_index_is_logged_and_shown_by_stats(setup, capsys):
    r, wt = setup
    D.db_path(r).unlink()                                            # `.vetgate` stays, the index is gone
    assert H.decide(_payload(wt, "src/b/util.js", COPY, sid="n1")) is None
    assert _log(r)[-1] == {**_log(r)[-1], "event": "skip", "reason": "no index"}
    dupes_cli.main(["stats", str(wt)])                               # run from the worktree: reads the main log
    out = capsys.readouterr().out
    assert "skipped 1 (no index 1)" in out and "(1 in worktrees)" in out
    assert "checked no new function" in out and "nothing to brake" not in out


def test_no_vetgate_folder_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_DUPES_HOOK_STATE", str(tmp_path / "state"))
    r = tmp_path / "plain"
    (r / "src").mkdir(parents=True)
    _git(r, "init", "-q")
    assert H.decide(_payload(r, "src/u.js", COPY)) is None
    assert not (r / ".vetgate").exists()


def test_stats_reused_in_worktree_and_check(setup, capsys):
    r, wt = setup
    assert H.decide(_payload(wt, "src/b/util.js", COPY, sid="s1"))
    assert H.decide(_payload(wt, "src/b/ok.js", OTHER.replace("useOrders", "useThing").replace("orders", "zz9"), sid="s1")) is None
    (wt / "src" / "b" / "util.js").write_text('import { formatRelativeTime } from "../a/time";\n'
                                              'export const x = formatRelativeTime(1);\n', encoding="utf-8")
    dupes_cli.main(["stats", str(r), "-v"])
    out = capsys.readouterr().out
    assert "reused 1" in out and "(2 in worktrees)" in out and str(wt) in out
    (wt / "src" / "b" / "copy.js").write_text(COPY, encoding="utf-8")
    assert dupes_cli.main(["check", str(wt / "src" / "b" / "copy.js")]) == 1
    assert "src/a/time.js:1" in capsys.readouterr().out
