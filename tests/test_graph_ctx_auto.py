"""route/table: snippets by default when one thing matched; off (with a note) when several matched; --ctx always wins."""
import pytest

from vetgate.graph.cli import main as gmain
from vetgate.graph.store import Graph

API = """namespace App;
public static class PumpEndpoints {
    public static void Map(IEndpointRouteBuilder app) {
        app.MapGet("/v2/pumps", List);
        app.MapGet("/v2/pumps/{id}", Get);
    }
    static IResult List(AppDb db) { var x = db.Pumps.ToList(); return Results.Ok(x); }
    static IResult Get(AppDb db, int id) { var x = db.Pumps.Find(id); return Results.Ok(x); }
}
public class AppDb : DbContext { public DbSet<Pump> Pumps => Set<Pump>(); }
"""


@pytest.fixture
def root(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api/Pumps.cs").write_text(API, encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    return str(tmp_path)


def run(capsys, *argv):
    assert gmain(list(argv)) == 0
    return capsys.readouterr().out


def test_several_routes_turn_snippets_off_with_a_note(root, capsys):
    out = run(capsys, "route", "GET /v2/pumps", "--root", root, "--no-fresh")
    assert "2 routes matched: snippets off (--ctx 3" in out and "|" not in out
    out = run(capsys, "route", "GET /v2/pumps", "--root", root, "--no-fresh", "--ctx", "2")
    assert "snippets off" not in out and "|" in out


def test_one_route_keeps_snippets(root, capsys):
    out = run(capsys, "route", "GET /v2/pumps/{id}", "--root", root, "--no-fresh")
    assert "snippets off" not in out and "|" in out
