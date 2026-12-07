"""C#: a variable set from a helper call takes the helper's return type (plain, Task<T>, tuple elements, Mock<T>);
helper(...).F() calls F on that type; a bare call reaches a `using static` class member."""
import sqlite3

import pytest

from vetgate.graph.extract import norm_recv
from vetgate.graph.store import Graph

SRC = """namespace App {
public interface IPump { int Prime(int a); }
public class Pump : IPump { public int Prime(int a) => a; public void Drain() { } }
public class Valve { public void Open() { } }
}
"""
FIX = """namespace App.Tests {
public static class PumpFixtures { public static int Warm(int n) => n; }
}
"""
TESTS = """using static App.Tests.PumpFixtures;
namespace App.Tests {
public class PumpTests {
    private static Pump Make() => new Pump();
    private (Pump pump, Mock<IPump> fake) Build() => default;
    private static async Task<Valve> ValveAsync() => new Valve();
    public async void A() {
        var p = Make();
        p.Drain();
        var (q, f) = Build();
        q.Drain();
        f.Setup(x => x.Prime(1));
        var v = await ValveAsync();
        v.Open();
        Make().Drain();
        Warm(3);
    }
}
}
"""


@pytest.fixture
def db(tmp_path):
    for rel, text in (("src/Pump.cs", SRC), ("test/Fixtures.cs", FIX), ("test/PumpTests.cs", TESTS)):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    c = sqlite3.connect(str(tmp_path / ".vetgate/graph.db"))
    yield c
    c.close()


def test_helper_return_types_reach_members(db):
    got = {(line, name): (conf, q) for line, name, conf, q in db.execute(
        "SELECT r.line,n.name,r.conf,(SELECT p.name||'.'||s.name FROM symbols s LEFT JOIN symbols p ON p.id=s.parent WHERE s.id=r.dst) "
        "FROM refs r JOIN names n ON n.id=r.name_id JOIN files f ON f.id=r.file_id WHERE r.kind='call' AND f.path='test/PumpTests.cs'")}
    want = {(9, "Drain"): "Pump.Drain", (11, "Drain"): "Pump.Drain", (12, "Prime"): "IPump.Prime", (14, "Open"): "Valve.Open",
            (15, "Drain"): "Pump.Drain", (16, "Warm"): "PumpFixtures.Warm"}
    for k, q in want.items():
        assert got[k] == ("r", q), (k, got.get(k))


def test_call_receiver_keeps_only_a_single_bare_call():
    assert norm_recv("Build(a, f(b))") == "Build()"
    assert norm_recv("Build(p).X") == "?" and norm_recv("a.b(c)") == "?" and norm_recv("Foo(a)(b)") == "?"
