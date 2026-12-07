"""Fixes from an external stress run: `path` honours --depth and says when it hit the limit; `%`/`_` are literal in
every LIKE on user text; empty TARGET and --depth < 1 are refused."""
import pytest

from vetgate.graph.cli import main as gmain
from vetgate.graph.store import Graph

CTX = """namespace App;
public class AppDb : DbContext {
    public DbSet<Ledger> Ledgers => Set<Ledger>();
}
"""
HOPS = 12


def chain():
    body = ["namespace App;", "public class Deep {"]
    for i in range(HOPS):
        body.append(f"    public void Hop{i:02d}(AppDb db) {{ Hop{i + 1:02d}(db); }}")
    body.append(f"    public void Hop{HOPS:02d}(AppDb db) {{ db.Ledgers.Add(new Ledger()); db.SaveChanges(); }}")
    body.append("    public void Odd_name(AppDb db) { }")
    body.append("}")
    return "\n".join(body) + "\n"


@pytest.fixture
def proj(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api/AppDb.cs").write_text(CTX, encoding="utf-8")
    (tmp_path / "api/Deep.cs").write_text(chain(), encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    yield tmp_path
    g.close()


def run(capsys, *argv):
    assert gmain(list(argv)) == 0
    return capsys.readouterr().out


def test_path_reports_the_hop_limit_and_depth_raises_it(proj, capsys):
    r = str(proj)
    short = run(capsys, "path", "Deep.Hop00", "ledgers", "--root", r, "--no-fresh")
    assert "no path within 9 hops" in short and "--depth 18" in short
    deep = run(capsys, "path", "Deep.Hop00", "ledgers", "--root", r, "--depth", "20", "--no-fresh", "--ctx", "0", "--max-tokens", "4000")
    assert "-> table ledgers" in deep and "Hop12" in deep
    near = run(capsys, "path", f"Deep.Hop{HOPS - 3:02d}", "ledgers", "--root", r, "--no-fresh")
    assert "-> table ledgers" in near


def test_like_wildcards_are_literal(proj, capsys):
    r = str(proj)
    assert run(capsys, "where", "%", "--root", r, "--no-fresh").strip() == "none"
    assert "Hop" not in run(capsys, "where", "_", "--root", r, "--no-fresh")
    assert "Odd_name" in run(capsys, "where", "d_n", "--root", r, "--no-fresh")
    assert "none" in run(capsys, "table", "%", "--root", r, "--no-fresh")


def test_empty_target_and_bad_depth_are_refused(proj, capsys):
    r = str(proj)
    assert run(capsys, "where", "", "--root", r, "--no-fresh").strip() == "error: empty TARGET"
    assert run(capsys, "where", "   ", "--root", r, "--no-fresh").strip() == "error: empty TARGET"
    for d in ("0", "-5"):
        assert "--depth must be 1 or more" in run(capsys, "path", "Deep.Hop00", "ledgers", "--root", r, "--depth", d, "--no-fresh")


def test_mcp_depth_zero_is_refused_like_the_cli(proj):
    from vetgate.graph.mcp import Server
    out, err = Server(root=str(proj)).call("path", {"target": "Deep.Hop00", "to": "ledgers", "depth": 0})
    assert "--depth must be 1 or more" in out
