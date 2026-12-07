"""Graph Read hook: outline once per file per session, silent pass-through everywhere else."""
import io
import json

import pytest

from vetgate import graph_hook as H
from vetgate.graph.cli import main as gmain


def cs_file(n_methods=60, extra=""):
    work = "".join(f"        var v{j} = x + {j};  // some work to make the method body realistic\n" for j in range(12))
    body = "\n".join(f"    public int M{i}(int x)\n    {{\n{work}        return x * {i};\n    }}\n" for i in range(n_methods))
    return f"namespace App;\npublic class Big\n{{\n{body}{extra}}}\n"


@pytest.fixture
def proj(tmp_path, monkeypatch):
    for k in ("VETGATE_GRAPH_DB", "VETGATE_GRAPH_ROOT", "VETGATE_GRAPH_HOOK", "VETGATE_GRAPH_HOOK_MIN_LINES", "VETGATE_GRAPH_HOOK_BUDGET_MS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("VETGATE_GRAPH_HOOK_STATE", str(tmp_path / "_state"))
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Big.cs").write_text(cs_file(), encoding="utf-8")
    (tmp_path / "src" / "Small.cs").write_text("namespace App;\npublic class Small { public void A() { } }\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("x\n" * 2000, encoding="utf-8")
    assert gmain(["build", str(tmp_path)]) == 0
    return tmp_path


def payload(proj, rel="src/Big.cs", sid="s1", tool="Read", **ti):
    return {"session_id": sid, "tool_name": tool, "tool_input": {"file_path": str(proj / rel), **ti}}


def test_outline_once_then_through(proj):
    out = H.decide(payload(proj))
    assert out and out.startswith("outline src/Big.cs ") and "M0(int x)" in out and "M59(int x)" in out
    assert "\n4-19 method Big.M0(int x)" in out
    assert H.decide(payload(proj)) is None          # second plain Read of the same file goes through
    assert H.decide(payload(proj, sid="s2"))        # another session gets the outline again


def test_main_output_is_a_deny_with_reason(proj, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload(proj))))
    assert H.main() == 0
    o = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert o["hookEventName"] == "PreToolUse" and o["permissionDecision"] == "deny" and "M7(int x)" in o["permissionDecisionReason"]


@pytest.mark.parametrize("kw", [dict(offset=10), dict(limit=50), dict(offset=1, limit=20), dict(offset=0)])
def test_range_reads_pass(proj, kw):
    assert H.decide(payload(proj, **kw)) is None


def test_small_non_source_missing_and_other_tools_pass(proj):
    assert H.decide(payload(proj, "src/Small.cs")) is None
    assert H.decide(payload(proj, "notes.md")) is None
    assert H.decide(payload(proj, tool="Grep")) is None
    assert H.decide({"tool_name": "Read", "tool_input": {"file_path": str(proj / "src" / "Big.cs")}}) is None   # no session id


def test_not_in_graph_passes(proj):
    (proj / "src" / "New.cs").write_text(cs_file(), encoding="utf-8")
    assert H.decide(payload(proj, "src/New.cs")) is None


def test_no_db_passes(tmp_path):
    (tmp_path / "A.cs").write_text(cs_file(), encoding="utf-8")
    assert H.decide(payload(tmp_path, "A.cs")) is None


def test_disabled_and_threshold_env(proj, monkeypatch):
    monkeypatch.setenv("VETGATE_GRAPH_HOOK", "0")
    assert H.decide(payload(proj)) is None
    monkeypatch.delenv("VETGATE_GRAPH_HOOK")
    monkeypatch.setenv("VETGATE_GRAPH_HOOK_MIN_LINES", "100000")
    assert H.decide(payload(proj)) is None


def test_stale_file_is_refreshed_before_answering(proj):
    (proj / "src" / "Big.cs").write_text(cs_file(extra="    public void Added() { }\n"), encoding="utf-8")
    out = H.decide(payload(proj))
    assert out and "Big.Added()" in out


def test_stale_and_budget_exceeded_passes_silently(proj, monkeypatch):
    (proj / "src" / "Big.cs").write_text(cs_file(extra="    public void Added() { }\n"), encoding="utf-8")
    monkeypatch.setenv("VETGATE_GRAPH_HOOK_BUDGET_MS", "-1000")
    assert H.decide(payload(proj)) is None
    from vetgate.graph.store import Graph
    g = Graph(proj, create=False)     # the DB is intact and still updatable afterwards
    assert g.update(["src/Big.cs"])["changed"] == 1
    g.close()


def test_errors_never_fail(proj, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert H.main() == 0 and capsys.readouterr().out == ""
    monkeypatch.setattr(H, "decide", lambda *a, **k: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload(proj))))
    assert H.main() == 0 and capsys.readouterr().out == ""


def test_outline_is_capped(proj):
    (proj / "src" / "Big.cs").write_text(cs_file(1500), encoding="utf-8")
    gmain(["update", str(proj)])
    out = H.decide(payload(proj))
    assert H.tokens(out) <= H.OUTLINE_MAX_TOKENS and "more symbols" in out
