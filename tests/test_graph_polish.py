"""Batch queries share one token ceiling; CLI validation errors exit 2; `none` rescans at most once per cooldown;
`ui0` says it is not proof when the repo has unconfirmed UI calls."""
import json
import time

import pytest

from vetgate.graph import cli, fresh
from vetgate.graph.cli import main as gmain
from vetgate.graph.store import Graph

SRC = "".join(f"export function helper{i}(x) {{ return x + {i}; }}\n" for i in range(120))
USE = "".join(f"import {{ helper{i} }} from './lib.js';\n" for i in range(120)) + \
    "export function useAll() {\n" + "".join(f"  helper{i}(1);\n" for i in range(120)) + "}\n"


@pytest.fixture
def root(tmp_path):
    (tmp_path / "lib.js").write_text(SRC, encoding="utf-8")
    (tmp_path / "use.js").write_text(USE, encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    return tmp_path


def test_batch_shares_one_ceiling(root, capsys):
    qs = ["where helper", "callees useAll", "file lib.js", "file use.js", "where helper1"]
    assert gmain(["q", "--root", str(root)] + qs) == 0
    out = capsys.readouterr().out
    assert len(out) <= (cli.BATCH_TOKENS + 400) * 4
    assert out.count("## ") == len(qs)


def test_cli_validation_error_exits_2(root, capsys):
    assert gmain(["where", " ", "--root", str(root)]) == 2
    assert "error: empty TARGET" in capsys.readouterr().out


def test_none_rescan_cooldown(root, monkeypatch):
    g = Graph(root)
    calls = []
    real = fresh.changed_files
    monkeypatch.setattr(fresh, "changed_files", lambda gg: calls.append(1) or real(gg))
    fresh._clean_scan.clear()

    class A:
        cmd, no_fresh = "where", False

    run = lambda gg, a: "none"
    fresh.guarded(g, A(), run)
    fresh.guarded(g, A(), run)
    assert len(calls) == 1
    fresh._clean_scan[str(g.root)] = time.monotonic() - fresh.SCAN_COOLDOWN - 1
    fresh.guarded(g, A(), run)
    assert len(calls) == 2
    g.close()


def test_ui0_note(root):
    g = Graph(root)
    g.db.execute("INSERT OR REPLACE INTO meta VALUES('xstats',?)", (json.dumps({"unconfirmed": 7}),))
    assert "7 UI calls unconfirmed" in cli._ui0_note(g.db)
    g.db.execute("INSERT OR REPLACE INTO meta VALUES('xstats',?)", (json.dumps({"unconfirmed": 0}),))
    assert cli._ui0_note(g.db) == ""
    g.close()
