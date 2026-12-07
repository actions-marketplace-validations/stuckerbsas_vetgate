"""One MCP server answers for several repos: an optional `root` picks the repo (nearest .vetgate/graph.db at or above it)."""
import json

from vetgate.graph.mcp import Server, tool_list
from vetgate.graph.store import Graph


def repo(path, cls):
    (path / "src").mkdir(parents=True)
    (path / "src" / f"{cls}.cs").write_text(f"namespace App;\npublic class {cls} {{ public void Run() {{ }} }}\n", encoding="utf-8")
    g = Graph(path)
    g.update()
    g.close()
    return path


def test_root_picks_the_repo_and_default_stays(tmp_path):
    a, b = repo(tmp_path / "alpha", "Kettle"), repo(tmp_path / "beta", "Lantern")
    srv = Server(root=str(a))
    out, bad = srv.call("graph", {"cmd": "where", "target": "Lantern"})
    assert not bad and "none" in out
    out, bad = srv.call("graph", {"cmd": "where", "target": "Lantern", "root": str(b / "src")})
    assert not bad and "Lantern" in out and "none" not in out
    out, bad = srv.call("graph", {"cmd": "where", "target": "Kettle"})
    assert not bad and "Kettle" in out
    out, bad = srv.call("graph", {"queries": ["where Lantern"], "root": str(b)})
    assert not bad and "Lantern" in out


def test_root_without_graph_or_folder_is_an_error(tmp_path):
    a = repo(tmp_path / "alpha", "Kettle")
    (tmp_path / "bare").mkdir()
    srv = Server(root=str(a))
    out, bad = srv.call("graph", {"cmd": "where", "target": "X", "root": str(tmp_path / "bare")})
    assert bad and "vetgate graph build" in out
    out, bad = srv.call("graph", {"cmd": "where", "target": "X", "root": str(tmp_path / "missing")})
    assert bad and "not a folder" in out


def test_schemas_offer_root():
    for t in tool_list(False) + tool_list(True) + tool_list("grep"):
        assert "root" in t["inputSchema"]["properties"], t["name"]
    assert json.dumps(tool_list(False))
