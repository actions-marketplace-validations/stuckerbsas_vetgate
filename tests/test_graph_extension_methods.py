"""C# extension methods: `x.F()` reaches `static F(this T x)` when x's type (or a base / interface) is T, also for library
types (DateTime); overloads by `this` type pick the right one; a same-named instance member still wins."""
import sqlite3

import pytest

from vetgate.graph.store import Graph

EXT = """namespace App;
public enum Hue { Red }
public enum Tone { Low }
public interface IShape { }
public class Box : IShape { public string Label() => "b"; }
public static class Wire {
    public static string ToWire(this Hue v) => "h";
    public static string ToWire(this Tone v) => "t";
    public static double Area(this IShape s) => 1;
    public static string Label(this Box b) => "ext";
    public static DateTime Utc(this DateTime d) => d;
}
"""
USE = """namespace App;
public class User {
    public void Go(Hue h, Tone t, Box b, DateTime d) {
        h.ToWire();
        t.ToWire();
        b.Area();
        b.Label();
        d.Utc();
        new Box().Area();
    }
}
"""


@pytest.fixture
def db(tmp_path):
    (tmp_path / "Ext.cs").write_text(EXT, encoding="utf-8")
    (tmp_path / "Use.cs").write_text(USE, encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    c = sqlite3.connect(str(tmp_path / ".vetgate/graph.db"))
    yield c
    c.close()


def test_extension_calls_resolve_by_receiver_type(db):
    got = {(line, name): (conf, sig) for line, name, conf, sig in db.execute(
        "SELECT r.line,n.name,r.conf,(SELECT (SELECT name FROM symbols WHERE id=s.parent)||'.'||s.sig FROM symbols s WHERE s.id=r.dst) "
        "FROM refs r JOIN names n ON n.id=r.name_id JOIN files f ON f.id=r.file_id WHERE r.kind='call' AND f.path='Use.cs'")}
    assert got[(4, "ToWire")] == ("r", "Wire.(this Hue v)")
    assert got[(5, "ToWire")] == ("r", "Wire.(this Tone v)")
    assert got[(6, "Area")] == ("r", "Wire.(this IShape s)")
    assert got[(7, "Label")] == ("r", "Box.()")
    assert got[(8, "Utc")] == ("r", "Wire.(this DateTime d)")
    assert got[(9, "Area")] == ("r", "Wire.(this IShape s)")
