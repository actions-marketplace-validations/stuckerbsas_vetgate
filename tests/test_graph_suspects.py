from vetgate.graph.cli import main as gmain


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _repo(tmp_path):
    _w(tmp_path, "src/Billing/PriceCalc.cs", "namespace App;\npublic class PriceCalc {\n  public int Total(int a) { return Helper.Round(a); }\n  private static int Secret() { return 1; }\n}\n")
    _w(tmp_path, "src/Billing/Helper.cs", "namespace App;\npublic static class Helper {\n  public static int Round(int a) { return a; }\n}\n")
    _w(tmp_path, "src/Other/Unrelated.cs", "namespace App;\npublic class Unrelated { public void X() {} }\n")
    _w(tmp_path, "tests/App.Tests/PriceCalcRoundingTests.cs",
       "namespace App.Tests;\npublic class PriceCalcRoundingTests {\n  [Fact] public void Rounds() { var c = new PriceCalc(); Assert.Equal(2, c.Total(2)); }\n"
       "  [Fact] public void Private() { typeof(PriceCalc).GetMethod(\"Secret\"); }\n"
       "  [Fact] public void Anchor() { var s = File.ReadAllText(\"src/Billing/Helper.cs\"); }\n}\n")
    assert gmain(["build", str(tmp_path)]) == 0
    return tmp_path


def test_suspects_ranks_by_evidence(tmp_path, capsys):
    r = _repo(tmp_path)
    capsys.readouterr()
    assert gmain(["suspects", "PriceCalcRoundingTests.Rounds", "--root", str(r)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("test tests/App.Tests/PriceCalcRoundingTests.cs")
    assert out[1].startswith("src/Billing/PriceCalc.cs") and "call" in out[1] and "name" in out[1] and "Total" in out[1]
    body = "\n".join(out)
    assert "Secret" in body and "refl" in body               # reflection by name
    assert "src/Billing/Helper.cs  text" in body              # path written in the test
    assert "Unrelated" not in body


def test_suspects_by_file_and_unknown(tmp_path, capsys):
    r = _repo(tmp_path)
    capsys.readouterr()
    assert gmain(["suspects", "tests/App.Tests/PriceCalcRoundingTests.cs", "--root", str(r)]) == 0
    assert "src/Billing/PriceCalc.cs" in capsys.readouterr().out
    assert gmain(["suspects", "NoSuchTests", "--root", str(r)]) == 0
    assert capsys.readouterr().out.startswith("none")


def test_batch_runs_several_queries_in_one_call(tmp_path, capsys):
    r = _repo(tmp_path)
    capsys.readouterr()
    assert gmain(["q", "where PriceCalc", "callers Helper.Round", "bogus x", "suspects PriceCalcRoundingTests", "--root", str(r)]) == 0
    out = capsys.readouterr().out
    assert out.count("## ") == 4
    assert "## where PriceCalc" in out and "src/Billing/PriceCalc.cs" in out
    assert "## callers Helper.Round" in out and "Total" in out
    assert "## bogus x\nerror: not a query" in out


def test_mcp_queries_batch(tmp_path):
    import io, json
    from vetgate.graph import mcp
    r = _repo(tmp_path)
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "graph", "arguments": {"queries": ["where PriceCalc", "where Helper"]}}}]
    out = io.StringIO()
    mcp.serve(str(r), io.StringIO("\n".join(json.dumps(x) for x in reqs) + "\n"), out)
    txt = json.loads(out.getvalue().splitlines()[0])["result"]["content"][0]["text"]
    assert "## where PriceCalc" in txt and "## where Helper" in txt


def test_search_grep_compatible_with_graph_facts(tmp_path):
    import sqlite3
    from vetgate.graph import search as S
    r = _repo(tmp_path)
    db = sqlite3.connect(str(r / ".vetgate" / "graph.db"))
    S._CACHE.clear()
    out = S.search(str(r), db, {"pattern": "Round", "output_mode": "content"})
    assert out.startswith("graph: method Helper.Round defined src/Billing/Helper.cs:3-3")
    assert "src/Billing/PriceCalc.cs:3:" in out
    out = S.search(str(r), db, {"pattern": "class", "glob": "!**/tests/** *.cs", "output_mode": "files_with_matches"})
    assert "tests/" not in out and "src/Billing/Helper.cs" in out
    assert S.search(str(r), db, {"pattern": "nothinghere123"}) == "No matches found"
