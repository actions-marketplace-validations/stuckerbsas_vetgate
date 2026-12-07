"""Graph delivery layer: background refresh, git hooks, staleness guard, sig format, MCP server, instructions."""
import io
import json
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest

from vetgate.graph import bg, deliver, fmt, githooks, mcp, posthook
from vetgate.graph.cli import main as gmain, parser, run_query
from vetgate.graph.store import Graph

TS_A = "import { save } from './b';\nexport function create(x) {\n  return save(x);\n}\n"
TS_B = "export function save(x) {\n  return x;\n}\n"


def git(d, *a):
    subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "a.ts").write_text(TS_A, encoding="utf-8")
    (tmp_path / "b.ts").write_text(TS_B, encoding="utf-8")
    git(tmp_path, "init", "-q")
    g = Graph(tmp_path)
    g.update()
    g.close()
    return tmp_path


def q(repo, *argv):
    a = parser().parse_args([*argv, "--root", str(repo)])
    g = Graph(repo, create=False)
    try:
        return deliver.query(g, a, run_query)
    finally:
        g.close()


def test_posthook_queues_and_worker_updates(repo, monkeypatch):
    spawned = []
    monkeypatch.setattr(bg, "spawn", lambda r: spawned.append(r))
    time.sleep(0.02)
    (repo / "b.ts").write_text(TS_B + "export function extra() {}\n", encoding="utf-8")
    assert posthook.touch(repo / "b.ts") is True
    assert spawned and (repo / ".vetgate" / "graph.pending").read_text().strip() == "b.ts"
    assert bg.drain(repo)["changed"] == 1
    assert "extra" in q(repo, "where", "extra", "--no-fresh")
    assert not (repo / ".vetgate" / "graph.lock").exists()


def test_posthook_ignores_no_db_and_other_files(tmp_path, repo, monkeypatch):
    monkeypatch.setattr(bg, "spawn", lambda r: pytest.fail("spawned"))
    other = tmp_path.parent / (tmp_path.name + "_nodb")
    other.mkdir()
    (other / "x.ts").write_text("x", encoding="utf-8")
    assert posthook.touch(other / "x.ts") is False
    (repo / "notes.md").write_text("x", encoding="utf-8")
    assert posthook.touch(repo / "notes.md") is False
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "z.ts").write_text("x", encoding="utf-8")
    assert posthook.touch(repo / "node_modules" / "z.ts") is False


def test_lock_single_worker_and_queue_coalescing(repo, monkeypatch):
    lock = repo / ".vetgate" / "graph.lock"
    lock.write_text("1")
    spawned = []
    monkeypatch.setattr(bg, "spawn", lambda r: spawned.append(r))
    bg.request(repo, ["a.ts"])
    assert not spawned   # a worker is running: it will drain the queue
    assert bg.drain(repo) is None   # and a second one does not start
    lock.unlink()


def test_hook_output_unchanged(repo, capsys, monkeypatch):
    from vetgate import hook
    monkeypatch.setattr(bg, "spawn", lambda r: None)
    (repo / "a.ts").write_text(TS_A + "const q = `SELECT * FROM t WHERE id = ${req.query.id}`; db.query(q);\n", encoding="utf-8")
    payload = json.dumps({"tool_input": {"file_path": str(repo / "a.ts")}})

    def out():
        monkeypatch.setattr("sys.stdin", io.StringIO(payload))
        hook.run()
        return capsys.readouterr().out
    with_graph = out()
    monkeypatch.setattr(posthook, "touch", lambda p: False)
    assert out() == with_graph


def test_git_hooks_install_chain_uninstall(repo):
    d = repo / ".git" / "hooks"
    (d / "post-merge").write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    (d / "post-checkout").write_text("#!/usr/bin/env python3\nprint('py')\n", encoding="utf-8")
    before = {n: (d / n).read_text() if (d / n).exists() else None for n in githooks.NAMES}
    assert githooks.install(repo) == list(githooks.NAMES)
    assert githooks.install(repo) == list(githooks.NAMES)   # idempotent
    pm = (d / "post-merge").read_text()
    assert pm.count(githooks.BEGIN) == 1 and "echo mine" in pm and pm.startswith("#!/bin/sh")
    assert (d / "post-checkout.vetgate-orig").read_text() == before["post-checkout"]
    assert "post-checkout.vetgate-orig" in (d / "post-checkout").read_text()
    assert githooks.status(repo) == list(githooks.NAMES)
    githooks.uninstall(repo)
    assert (d / "post-merge").read_text() == before["post-merge"]
    assert (d / "post-checkout").read_text() == before["post-checkout"] and not (d / "post-checkout.vetgate-orig").exists()
    assert not (d / "post-rewrite").exists()


def test_git_hook_runs_background_update(repo):
    githooks.install(repo)
    git(repo, "add", "."); git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "1")
    git(repo, "checkout", "-qb", "feat")
    (repo / "c.ts").write_text("export function fresh1() {}\n", encoding="utf-8")
    git(repo, "add", "."); git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "2")
    git(repo, "checkout", "-q", "master") if subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "-q", "master"]).returncode == 0 else git(repo, "checkout", "-q", "-")
    g = Graph(repo, create=False)
    try:
        for _ in range(100):   # detached worker: wait (bounded)
            if not g.db.execute("SELECT 1 FROM files WHERE path='c.ts'").fetchone():
                break
            time.sleep(0.1)
        else:
            pytest.fail("worker never removed the file that left the working tree")
    finally:
        g.close()


def test_stale_guard_refreshes_result_files(repo):
    time.sleep(0.02)
    (repo / "b.ts").write_text("// pad\n" + TS_B, encoding="utf-8")   # `save` moved from line 1 to 2, graph not told
    out = q(repo, "where", "save")
    assert "2-4" in out and "!stale" not in out


def test_stale_marked_when_refresh_fails(repo, monkeypatch):
    from vetgate.graph import fresh
    monkeypatch.setattr(fresh, "refresh", lambda g, p: False)
    time.sleep(0.02)
    (repo / "b.ts").write_text("// pad\n" + TS_B, encoding="utf-8")
    out = q(repo, "where", "save")
    assert "!stale b.ts" in out


def test_sig_format_shows_source_and_exact_call_line(repo):
    out = q(repo, "callers", "save", "--fmt", "sig")
    assert "export function create(x) {" in out and "L3: return save(x);" in out
    assert fmt.ENRICH is None   # restored
    out2 = q(repo, "callees", "create", "--fmt", "sig")
    assert "export function save(x) {" in out2 and "L3 a.ts: return save(x);" in out2


def test_mcp_roundtrip(repo):
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "graph", "arguments": {"cmd": "callers", "target": "save", "sig": True}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "bogus"}]
    out = io.StringIO()
    mcp.serve(str(repo), io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\nnot json\n"), out)
    r = [json.loads(l) for l in out.getvalue().splitlines()]
    assert [x["id"] for x in r] == [1, 2, 3, 4, 5, None]
    assert r[0]["result"]["protocolVersion"] == "2025-06-18" and "tools" in r[0]["result"]["capabilities"]
    assert [t["name"] for t in r[1]["result"]["tools"]] == ["graph"] and "callees" in r[1]["result"]["tools"][0]["inputSchema"]["properties"]["cmd"]["enum"]
    assert len(json.dumps(r[1]["result"])) / 4 < 200
    assert "L3: return save(x);" in r[2]["result"]["content"][0]["text"]
    assert r[3]["result"]["isError"] is True and r[4]["error"]["code"] == -32601 and r[5]["error"]["code"] == -32700


def test_mcp_split_tools(repo):
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "where", "arguments": {"target": "save"}}}]
    out = io.StringIO()
    mcp.serve(str(repo), io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"), out, split=True)
    r = [json.loads(l) for l in out.getvalue().splitlines()]
    assert len(r[0]["result"]["tools"]) == 10 and "save" in r[1]["result"]["content"][0]["text"]


def test_mcp_without_graph(tmp_path):
    out = io.StringIO()
    mcp.serve(str(tmp_path), io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "where", "arguments": {"target": "x"}}}) + "\n"), out)
    assert json.loads(out.getvalue())["result"]["isError"] is True


def test_instructions_short(capsys):
    assert gmain(["instructions"]) == 0
    t = capsys.readouterr().out
    assert len(t) / 4 <= 120 and "verify" in t
