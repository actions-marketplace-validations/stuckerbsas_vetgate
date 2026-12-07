"""C# test doubles resolve to the mocked type: Mock<T> / Substitute.For<T> / Mock.Of<T>, the lambda of m.Setup(x => x.F()),
m.Object.F(), m.Received().F(); and a bare type name skips a same-named type nested in another file's class."""
import sqlite3

import pytest

from vetgate.graph.store import Graph

DEP = """namespace App {
public interface IPump { int Prime(int a); void Drain(string s); void Reset(); }
public class Gauge { }
}
"""
TESTS = """namespace App.Tests {
public class PumpTests {
    private readonly Mock<IPump> _pump = new();
    public class Gauge { }
    public void A() {
        var m = new Mock<IPump>();
        m.Setup(x => x.Prime(1)).Returns(2);
        m.Verify((y) => y.Drain("a"), Times.Once);
        _pump.Object.Prime(3);
        var s = Substitute.For<IPump>();
        s.Received(1).Drain("b");
        s.Prime(4);
        var o = Mock.Of<IPump>();
        o.Drain("c");
        var g = new Gauge();
    }
}
}
"""
OTHER = """namespace App.Tests {
public class Panel { public void B() { var g = new Gauge(); } }
}
"""


@pytest.fixture
def db(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
    (tmp_path / "src/IPump.cs").write_text(DEP, encoding="utf-8")
    (tmp_path / "test/PumpTests.cs").write_text(TESTS, encoding="utf-8")
    (tmp_path / "test/Panel.cs").write_text(OTHER, encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    c = sqlite3.connect(str(tmp_path / ".vetgate/graph.db"))
    yield c
    c.close()


def calls(db, path):
    return {(line, name): (conf, dst) for line, name, conf, dst in db.execute(
        "SELECT r.line,n.name,r.conf,(SELECT f2.path||':'||s.name FROM symbols s JOIN files f2 ON f2.id=s.file_id WHERE s.id=r.dst) "
        "FROM refs r JOIN names n ON n.id=r.name_id JOIN files f ON f.id=r.file_id WHERE r.kind='call' AND f.path=?", (path,))}


def test_mock_calls_reach_the_mocked_interface(db):
    c = calls(db, "test/PumpTests.cs")
    for line, name in ((7, "Prime"), (8, "Drain"), (9, "Prime"), (11, "Drain"), (12, "Prime"), (14, "Drain")):
        assert c[(line, name)] == ("r", f"src/IPump.cs:{name}"), (line, name, c.get((line, name)))


def test_mock_api_is_not_linked_and_no_alias_ref_is_left(db):
    c = calls(db, "test/PumpTests.cs")
    assert all(dst is None for (line, name), (conf, dst) in c.items() if name in ("Setup", "Verify", "Received", "Returns"))
    recvs = {r for r, in db.execute("SELECT (SELECT name FROM names WHERE id=recv_id) FROM refs WHERE kind='call'")}
    assert not {"x", "y", "Object"} & recvs


def test_bare_type_name_skips_a_nested_type_of_another_file(db):
    assert calls(db, "test/Panel.cs")[(2, "Gauge")] == ("r", "src/IPump.cs:Gauge")
    assert calls(db, "test/PumpTests.cs")[(15, "Gauge")] == ("r", "test/PumpTests.cs:Gauge")
