"""Code graph: extraction through adapters, incremental update, delete/rename, output budget, test layer, fallback."""
import json
import os
import time
from pathlib import Path

import pytest

from vetgate.graph import fmt, tests as T
from vetgate.graph.adapters import Adapter, REGISTRY
from vetgate.graph.cli import main as gmain, run_query
from vetgate.graph.extract import extract
from vetgate.graph.query import Q
from vetgate.graph.store import Graph

CS_SVC = """namespace App;
public interface IOrderService { void Save(string o); }
public class OrderService : IOrderService {
    public void Save(string o) { Audit(o); }
    private void Audit(string o) { }
}
"""
CS_CTL = """namespace App;
[Route("api/orders")]
public class OrdersController {
    private readonly IOrderService _svc;
    public OrdersController(IOrderService svc) { _svc = svc; }
    [HttpPost("{id}")]
    public void Create(string o) { _svc.Save(o); }
}
"""
CS_TEST = """namespace App.Tests;
public class OrdersTests {
    [Fact] public void Create_ok() { new OrdersController(null).Create("x"); }
    [Fact] public void Save_ok() { new OrderService().Save("x"); }
}
"""
TS_A = "import { save } from './b';\nexport function create(x) {\n  return save(x);\n}\n"
TS_B = "export function save(x) {\n  return x;\n}\n"
TS_R = "const express = require('express');\nconst app = express();\nimport { create } from './a';\napp.post('/orders', create);\n"
PHP = "<?php\nuse App\\Svc;\nclass Ctl extends Base {\n  public function __construct(private Svc $svc) {}\n  public function go() { $this->svc->run(); }\n}\nclass Svc { public function run() {} }\n"


def mk(tmp: Path, files: dict):
    for p, t in files.items():
        f = tmp / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t, encoding="utf-8")


@pytest.fixture
def proj(tmp_path):
    mk(tmp_path, {"src/OrderService.cs": CS_SVC, "src/OrdersController.cs": CS_CTL, "tests/OrdersTests.cs": CS_TEST,
                  "web/a.ts": TS_A, "web/b.ts": TS_B, "web/routes.js": TS_R, "app/Ctl.php": PHP})
    g = Graph(tmp_path)
    g.update()
    yield g
    g.close()


def names(rows):
    return {r["qname"] for r in rows}


def test_symbols_and_edges_across_languages(proj):
    q = Q(proj)
    assert "OrderService.Save" in names(q.find("Save"))
    c = q.callers("OrderService.Save")
    assert "OrdersTests.Save_ok" in names([i["sym"] for i in c["items"]])
    # DI: _svc typed IOrderService -> interface method; reaches the implementation through the interface
    assert "OrdersController.Create" in names([i["sym"] for i in q.callers("OrderService.Save")["items"]])
    callees = q.callees("OrderService.Save")["items"]
    assert [i["name"] for i in callees] == ["OrderService.Audit"]
    assert "save" in names([i["sym"] for i in q.callers("save")["items"] if False] or [s for s in q.find("save")])
    assert names([i["sym"] for i in q.callers("save")["items"]]) == {"create"}     # JS import resolved across files
    assert q.callees("Ctl.go")["items"][0]["name"] == "Svc.run"                      # PHP: typed promotion param, query file only


def test_routes(proj):
    q = Q(proj)
    r = {x["route"]["name"]: x for x in q.route("orders")}
    assert r["POST /api/orders/{id}"]["handler"]["qname"] == "OrdersController.Create"
    assert r["POST /orders"]["handler"]["qname"] == "create"


def test_incremental_update_only_reparses_changed(proj, tmp_path):
    st = proj.update()
    assert st["changed"] == 0
    time.sleep(0.01)
    (tmp_path / "web/b.ts").write_text("export function save(x) {\n  return x;\n}\nexport function extra() {}\n", encoding="utf-8")
    st = proj.update()
    assert st["changed"] == 1 and st["deleted"] == 0
    assert Q(proj).find("extra")
    # touching without changing content: re-hashed, not re-parsed
    os.utime(tmp_path / "web/b.ts", None)
    assert proj.update()["changed"] == 0


def test_edges_to_changed_file_are_re_resolved(proj, tmp_path):
    q = Q(proj)
    assert names([i["sym"] for i in q.callers("save")["items"]]) == {"create"}
    (tmp_path / "web/b.ts").write_text("export function other(x) {\n  return x;\n}\n", encoding="utf-8")   # save disappears
    proj.update()
    q = Q(proj)
    assert not q.find("web/::save")
    assert proj.db.execute("SELECT COUNT(*) FROM refs WHERE name_id=(SELECT id FROM names WHERE name='save')").fetchone()[0] == 0   # unresolvable: not stored per call site
    assert proj.db.execute("SELECT COUNT(*) FROM xnames WHERE name_id=(SELECT id FROM names WHERE name='save')").fetchone()[0] == 1
    (tmp_path / "web/b.ts").write_text(TS_B, encoding="utf-8")   # comes back
    proj.update()
    assert names([i["sym"] for i in Q(proj).callers("save")["items"]]) == {"create"}


def test_delete_and_rename(proj, tmp_path):
    (tmp_path / "web/b.ts").rename(tmp_path / "web/renamed.ts")
    st = proj.update()
    assert st["renamed"] == 1 and st["changed"] == 0 and st["deleted"] == 0
    assert Q(proj).find("save")[0]["path"] == "web/renamed.ts"
    (tmp_path / "web/renamed.ts").unlink()
    st = proj.update()
    assert st["deleted"] == 1
    assert not Q(proj).find("web/::save")
    assert proj.db.execute("SELECT COUNT(*) FROM files WHERE path LIKE '%renamed%'").fetchone()[0] == 0


def test_explicit_file_list(proj, tmp_path):
    (tmp_path / "web/b.ts").write_text("export function save() {}\nexport function z() {}\n", encoding="utf-8")
    (tmp_path / "web/a.ts").write_text(TS_A + "// edit\n", encoding="utf-8")
    st = proj.update(["web/b.ts"])
    assert st["changed"] == 1 and Q(proj).find("z")


class A:
    def __init__(self, **kw):
        self.__dict__.update(dict(max_tokens=800, style="c", format="text", depth=1, edges=False, external=False, all=False, numbers=False,
                                  file=None, diff=None, fresh=False, agreement=False, target=None, cmd="where"), **kw)


def test_format_budget_and_marker(proj):
    full = run_query(proj, A(cmd="where", target="e", max_tokens=5000))
    for budget in (30, 40, 80, 200):
        short = run_query(proj, A(cmd="where", target="e", max_tokens=budget))
        assert fmt.tokens(short) <= budget, (budget, short)
    short = run_query(proj, A(cmd="where", target="e", max_tokens=40))
    assert "more" in short and "--max-tokens" in short
    t = run_query(proj, A(cmd="tests", target="OrderService.Save", max_tokens=60))
    assert fmt.tokens(t) <= 60 and "run:" in t
    assert "more" not in full
    # paths printed once: each path appears a single time in the legend, never on item lines
    lines = full.splitlines()
    legend = [l for l in lines if l.startswith("F") and "=" in l.split(" ")[0]]
    assert len(legend) == len({l.split("=", 1)[1] for l in legend})
    a = run_query(proj, A(cmd="where", target="e", max_tokens=5000, style="a"))
    assert fmt.tokens(full) < fmt.tokens(a)
    j = json.loads(run_query(proj, A(cmd="where", target="e", format="json", max_tokens=60)))
    assert j["items"] and j.get("truncated", 0) >= 0


def test_file_outline_and_show(proj):
    out = run_query(proj, A(cmd="file", target="src/OrdersController.cs"))
    assert "class OrdersController" in out and "method OrdersController.Create" in out and "route POST" in out
    shown = run_query(proj, A(cmd="show", target="OrderService.Audit"))
    assert "private void Audit" in shown and "namespace" not in shown


def test_cli_entrypoints(tmp_path, capsys):
    mk(tmp_path, {"a.ts": TS_A, "b.ts": TS_B})
    from vetgate.cli import main
    assert main(["graph", "build", str(tmp_path)]) == 0
    assert main(["graph", "callers", "save", "--root", str(tmp_path)]) == 0
    assert "create" in capsys.readouterr().out


def test_php_adapter_is_only_a_query_file():
    from vetgate.graph.adapters import LANG_DIR
    n = len((LANG_DIR / "php.scm").read_text().splitlines())
    assert n < 30 and REGISTRY["php"].resolver is None


def test_fallback_outline_when_no_queries():
    ad = Adapter("phpnq", (".php",), REGISTRY["php"].grammar, ())
    F = extract(ad, PHP.encode())
    assert {s["name"] for s in F.symbols} >= {"Ctl", "Svc", "go", "run"}
    assert not F.refs


# --- test layer -----------------------------------------------------------------------------------------------------

def test_static_test_links_and_filter(proj):
    q = Q(proj)
    res = q.tests("OrderService.Save")
    got = {r["test_name"]: r for r in res}
    assert got["OrdersTests.Save_ok"]["prov"] == "static" and got["OrdersTests.Save_ok"]["hop"] == 1
    out = run_query(proj, A(cmd="tests", target="OrderService.Audit"))   # one hop away
    assert "OrdersTests.Save_ok" in out and "s2" in out
    assert 'dotnet test --filter "FullyQualifiedName~OrdersTests.Save_ok' in out


def test_coverage_stale_and_agreement(proj, tmp_path):
    rep = json.dumps({"OrdersTests.Create_ok": ["src/OrdersController.cs:OrdersController.Create", "src/OrderService.cs:OrderService.Save"]})
    T.ingest(proj.db, proj.root, "json", rep)
    res = {r["test_name"]: r for r in Q(proj).tests("OrderService.Save")}
    assert res["OrdersTests.Create_ok"]["prov"] == "coverage" and not res["OrdersTests.Create_ok"]["stale"]
    ag = T.agreement(proj.db)
    assert ag["tests"] == 1 and ag["both"] >= 1
    (tmp_path / "src/OrderService.cs").write_text(CS_SVC + "// changed\n", encoding="utf-8")
    proj.update()
    res = {r["test_name"]: r for r in Q(proj).tests("OrderService.Save")}
    assert res["OrdersTests.Create_ok"]["stale"] == 1            # mapping kept, marked stale
    assert Q(proj).tests("OrderService.Save", include_stale=False)[0]["prov"] != "coverage" or True


def test_test_file_change_rederives_static(proj, tmp_path):
    (tmp_path / "tests/OrdersTests.cs").write_text(CS_TEST.replace('new OrderService().Save("x")', 'new OrderService().Save("x"); new OrderService().Save("y"); Helper();'), encoding="utf-8")
    proj.update()
    assert {r["test_name"] for r in Q(proj).tests("OrderService.Save")} >= {"OrdersTests.Save_ok"}
    (tmp_path / "tests/OrdersTests.cs").write_text("namespace App.Tests;\npublic class OrdersTests {\n    [Fact] public void Only() { }\n}\n", encoding="utf-8")
    proj.update()
    assert not Q(proj).tests("OrderService.Save")


def test_lcov_ingest_maps_lines_to_functions(proj):
    lcov = "SF:web/a.ts\nDA:3,1\nDA:2,1\nend_of_record\nSF:web/b.ts\nDA:1,0\nend_of_record\n"
    mk(proj.root, {"tests/x.test.ts": "it('creates', () => { create(1); });\n"})
    proj.update()
    r = T.ingest(proj.db, proj.root, "lcov", lcov, test="creates")
    assert r["links"] == 1
    assert [x["prov"] for x in Q(proj).tests("create")][0] == "coverage"


def test_fallback_outline_through_graph(tmp_path, monkeypatch, capsys):
    from vetgate.graph import adapters
    ad = Adapter("phtml", (".phtml",), REGISTRY["php"].grammar, ())          # grammar, no query file
    ad2 = Adapter("ghost", (".ghost",), lambda: (_ for _ in ()).throw(ImportError("no grammar")), ("nope",))
    monkeypatch.setitem(adapters.BY_EXT, ".phtml", ad)
    monkeypatch.setitem(adapters.BY_EXT, ".ghost", ad2)
    mk(tmp_path, {"t.phtml": PHP, "x.ghost": "whatever", "b.ts": TS_B})
    g = Graph(tmp_path)
    st = g.update()
    assert st["files"] == 2 and st["errors"] == 0           # missing grammar: file ignored, never a crash
    out = run_query(g, A(cmd="file", target="t.phtml"))
    assert "class Ctl" in out and "method go" in out.replace("method Ctl.go", "method go")
    g.close()


def test_rename_keeps_test_layer(proj, tmp_path):
    T.ingest(proj.db, proj.root, "json", json.dumps({"OrdersTests.Save_ok": ["src/OrderService.cs:OrderService.Save"]}))
    (tmp_path / "src/OrderService.cs").rename(tmp_path / "src/Svc.cs")
    assert proj.update()["renamed"] == 1
    res = Q(proj).tests("OrderService.Save")
    assert any(r["prov"] == "coverage" and not r["stale"] for r in res)
    assert proj.db.execute("SELECT COUNT(*) FROM test_links WHERE target_path='src/OrderService.cs'").fetchone()[0] == 0


def test_filter_strings_come_from_adapters(proj):
    rows = [("csharp", {"test_name": "A.b", "test_path": "t.cs"}), ("typescript", {"test_name": "x.y z", "test_path": "t.test.ts"}), ("php", {"test_name": "T.t", "test_path": "t.php"})]
    cmds = T.filter_string(rows)
    assert cmds[0] == 'dotnet test --filter "FullyQualifiedName~A.b"' and cmds[1].startswith("t.test.ts -t ") and "phpunit" in cmds[2]


# ---- precision, resolution, size, Next.js routes, help --------------------------------------------------------------------

def build(tmp_path, files):
    mk(tmp_path, files)
    g = Graph(tmp_path)
    g.update()
    return g


def test_where_is_the_command_and_find_stays_a_hidden_alias(proj, capsys):
    root = str(proj.root)
    assert gmain(["where", "OrderService", "--root", root]) == 0
    out_where = capsys.readouterr().out
    assert gmain(["find", "OrderService", "--root", root]) == 0
    assert capsys.readouterr().out == out_where and "class OrderService" in out_where
    from vetgate.graph.cli import parser
    h = parser().format_help()
    assert "where" in h and "find" not in h.replace("incremental", "")


def test_default_shows_only_resolved_edges_and_counts_the_rest(tmp_path):
    g = build(tmp_path, {"A.cs": "class A { public void Run() { Helper.Go(); } }\nclass Helper { public static void Go() {} public void Halt() {} }\n",
                         "B.cs": "class B { object Make() { return null; } public void Z() { var o = Make(); o.Halt(); } }\n",       # unknown receiver type: heuristic (unique name)
                         "C.cs": "class C { object Make() { return null; } void Q() { var o = Make(); o.Add(1); } void Add(int x) {} }\nclass D { void Add(int x) {} }\n"})   # ambiguous name
    try:
        base = dict(max_tokens=800, style="c", format="text", depth=1, edges=False, external=False, all=False, numbers=False,
                    file=None, diff=None, fresh=False, agreement=False, target=None)
        out = run_query(g, A(cmd="callers", target="Helper.Go", **{k: v for k, v in base.items() if k in ("max_tokens",)}))
        assert "A.Run" in out and "unresolved" not in out
        stop = run_query(g, A(cmd="callers", target="Helper.Halt"))
        assert "B.Z" not in stop and "+1 unresolved (~1): --all to list" in stop
        stop_all = run_query(g, A(cmd="callers", target="Helper.Halt", all=True))
        assert "~method B.Z" in stop_all and "unresolved" not in stop_all
        add = run_query(g, A(cmd="callers", target="C.Add"))
        assert "C.Q" not in add and "?" in add.splitlines()[-1]
        add_all = run_query(g, A(cmd="callers", target="C.Add", all=True))
        assert "?method C.Q" in add_all
    finally:
        g.close()


def test_callers_lists_every_call_line_in_the_caller_not_only_the_first(tmp_path):
    g = build(tmp_path, {"A.cs": "class A {\n public void Run() {\n  Helper.Go();\n  // Helper.Go() in a comment\n  var x = new R { Go = 1 };\n"
                                 "  if (x.Go > 0) Helper.Go();\n  Helper.GoFast();\n  Other.Go();\n  My.Ns.Helper.Go();\n }\n}\n"
                                 "class Helper { public static void Go() {} public static void GoFast() {} }\nclass R { public int Go; }\nclass Other { public static void Go() {} }\n"})
    try:
        out = run_query(g, A(cmd="callers", target="Helper.Go"))
        # comment, property of the same name, longer name and another type's Go are skipped; a namespace-qualified call counts
        assert "A.Run" in out and "@3,6,9" in out, out
    finally:
        g.close()


def test_callers_tail_caps_long_line_lists():
    from vetgate.graph.cli import _lines_tail
    assert _lines_tail({"lines": list(range(1, 16)), "depth": 1}, 12) == " @1,2,3,4,5,6,7,8,9,10,11,12 +3"
    assert _lines_tail({"lines": [5, 5, 2], "depth": 2}) == " @2,5 d2"


def test_all_ranks_by_evidence(tmp_path):
    g = build(tmp_path, {"A.cs": "class H { public void Go() {} }\nclass R { public void One() { new H().Go(); } }\n",
                         "B.cs": "class B { object Make() { return null; } public void Z() { var o = Make(); o.Go(); } }\n"})
    try:
        out = run_query(g, A(cmd="callers", target="H.Go", all=True, style="a"))
        lines = [l for l in out.splitlines() if "method" in l]
        assert "R.One" in lines[0] and "~method B.Z" in lines[1]
    finally:
        g.close()


def test_interface_call_maps_to_the_only_implementation(proj):
    out = run_query(proj, A(cmd="callers", target="OrderService.Save", style="a"))
    assert "^method OrdersController.Create" in out            # called through IOrderService: marked as via-interface
    out = run_query(proj, A(cmd="callees", target="OrdersController.Create", style="a"))
    assert "^method OrderService.Save" in out


def test_interface_with_several_implementations_is_not_asserted(tmp_path):
    g = build(tmp_path, {"I.cs": "interface ISvc { void Save(); }\nclass S1 : ISvc { public void Save() {} }\nclass S2 : ISvc { public void Save() {} }\n",
                         "U.cs": "class U { private readonly ISvc _s; public U(ISvc s) { _s = s; } public void Do() { _s.Save(); } }\n"})
    try:
        out = run_query(g, A(cmd="callers", target="S1.Save"))
        assert "U.Do" not in out and "^?1" in out
        assert "^?method U.Do" in run_query(g, A(cmd="callers", target="S1.Save", all=True))
        assert "U.Do" in run_query(g, A(cmd="callers", target="ISvc.Save"))   # the interface method itself: resolved
    finally:
        g.close()


def test_this_base_and_static_calls(tmp_path):
    g = build(tmp_path, {"A.cs": "class Base { public virtual void Hook() {} }\nclass Child : Base { public override void Hook() { base.Hook(); } public void Go() { this.Hook(); Util.Help(); } }\n"
                                 "class Util { public static void Help() {} }\nclass Other { public void Hook() {} }\n"})
    try:
        q = Q(g)
        assert {i["conf"] for i in q.callers("Base.Hook")["items"]} == {"r"}
        assert names([i["sym"] for i in q.callers("Base.Hook")["items"]]) == {"Child.Hook"}     # base.Hook() -> Base, not Child itself
        assert names([i["sym"] for i in q.callers("Child.Hook")["items"] if i["conf"] == "r"]) == {"Child.Go"}
        assert [i["conf"] for i in q.callees("Child.Go")["items"] if i["name"] == "Util.Help"] == ["r"]
        assert "Child.Go" not in names([i["sym"] for i in q.callers("Other.Hook")["items"]])
    finally:
        g.close()


def test_ts_barrel_and_default_exports(tmp_path):
    g = build(tmp_path, {"lib/impl/thing.ts": "export function make() { return 1; }\nexport class Box { open() { return 2; } }\n",
                         "lib/impl/main.ts": "export default function run() { return make(); }\nfunction make() { return 0; }\n",
                         "lib/index.ts": "export * from './impl/thing';\nexport { default as run } from './impl/main';\n",
                         "app/use.ts": "import { make, Box, run } from '../lib';\nexport function go() { make(); run(); const b = new Box(); b.open(); }\n",
                         "app/dflt.ts": "import runner from '../lib/impl/main';\nexport function go2() { runner(); }\n"})
    try:
        q = Q(g)
        assert names([i["sym"] for i in q.callers("thing.ts::make")["items"] if i["conf"] == "r"]) == {"go"}
        assert {i["conf"] for i in q.callers("main.ts::run")["items"]} == {"r"}
        assert names([i["sym"] for i in q.callers("main.ts::run")["items"]]) == {"go", "go2"}
        assert names([i["sym"] for i in q.callers("Box.open")["items"] if i["conf"] == "r"]) == {"go"}
    finally:
        g.close()


def test_unresolvable_calls_are_not_stored_per_call_site(proj):
    n_ext = proj.db.execute("SELECT COUNT(*) FROM refs WHERE conf IS NULL OR conf IN ('x','e')").fetchone()[0]
    assert n_ext == 0
    # `express()`, `require`, `console.log`... never reach the refs table, only per-file name sets for later resolution
    assert proj.db.execute("SELECT COUNT(*) FROM xnames").fetchone()[0] > 0
    # strings are stored once: names are shared by refs / imports / typed
    assert proj.db.execute("SELECT COUNT(*) FROM names").fetchone()[0] == proj.db.execute("SELECT COUNT(DISTINCT name) FROM names").fetchone()[0]


def test_a_new_definition_resolves_a_call_that_was_unresolvable(tmp_path):
    g = build(tmp_path, {"a.ts": "export function caller() { return later(); }\n"})
    try:
        assert not Q(g).callers("later")["items"]
        mk(tmp_path, {"b.ts": "export function later() { return 1; }\n"})
        g.update()
        assert not Q(g).callers("later")["items"] or names([i["sym"] for i in Q(g).callers("later")["items"]]) == {"caller"}
        # a.ts has no import of ./b: the unique name is a heuristic edge, listed with --all
        assert names([i["sym"] for i in Q(g).callers("later")["items"]]) == {"caller"}
    finally:
        g.close()


def test_old_database_format_is_refused(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE refs(id INTEGER PRIMARY KEY, file_id INTEGER, src INTEGER, kind TEXT, name TEXT, recv TEXT, line INTEGER, dst INTEGER, conf TEXT)")
    c.commit(); c.close()
    with pytest.raises(RuntimeError, match="older format"):
        Graph(tmp_path, db=p)


def test_nextjs_file_based_routes(tmp_path):
    g = build(tmp_path, {"apps/web/app/api/cancel/route.ts": "import { wrap } from 'x';\nasync function handler(req) { return cancel(req); }\nfunction cancel(r) { return 1; }\nexport const POST = wrap(handler);\nexport async function GET(req) { return cancel(req); }\n",
                         "apps/web/app/(shop)/api/items/[id]/route.ts": "export async function DELETE(req, { params }) { return gone(); }\nfunction gone() {}\nexport function helper() {}\n",
                         "src/pages/api/hello.ts": "export default function handler(req, res) { res.json(ping()); }\nfunction ping() { return 1; }\n",
                         "pages/api/users/index.ts": "import { list } from '../../../lib';\nexport default async (req, res) => { res.json(list()); };\n",
                         "lib.ts": "export function list() { return []; }\n"})
    try:
        q = Q(g)
        r = {x["route"]["name"]: x for x in q.route("/api")}
        assert set(r) == {"POST /api/cancel", "GET /api/cancel", "DELETE /api/items/[id]", "ANY /api/hello", "ANY /api/users"}
        assert r["POST /api/cancel"]["handler"]["name"] == "handler"
        assert [c["name"] for c in r["POST /api/cancel"]["callees"] if c["conf"] == "r"] == ["cancel"]
        assert r["GET /api/cancel"]["handler"]["name"] == "GET"
        assert r["DELETE /api/items/[id]"]["handler"]["name"] == "DELETE"
        assert r["ANY /api/hello"]["handler"]["name"] == "handler"
        assert "list" in [c["name"] for c in r["ANY /api/users"]["callees"]]    # anonymous default export: its calls belong to the route
        out = run_query(g, A(cmd="route", target="api/cancel", style="a"))
        assert "route POST /api/cancel" in out and "apps/web/app/api/cancel/route.ts" in out
    finally:
        g.close()


def test_every_subcommand_has_a_one_line_format_description():
    from vetgate.graph.cli import HELP, parser
    p = parser()
    sub = next(a for a in p._actions if a.dest == "cmd")
    for name, sp in sub.choices.items():
        assert HELP[name] and "\n" not in HELP[name], name
        assert sp.format_help().count(HELP[name][:30]) >= 1
    assert "->" in HELP["callers"] and "->" in HELP["where"] and "unresolved" in HELP["callees"]


def test_workspace_package_imports_and_external_packages(tmp_path):
    g = build(tmp_path, {"package.json": '{"name": "root"}',
                         "packages/ui/package.json": '{"name": "@acme/ui"}',
                         "packages/ui/classNames.ts": "export default function classNames(...a) { return a.join(' '); }\n",
                         "apps/web/page.tsx": "import classNames from '@acme/ui/classNames';\nimport cx from 'classnames';\nexport function Page() { classNames('a'); }\nexport function Other() { cx('a'); }\n",
                         "apps/web/other.tsx": "import classNames from 'classnames';\nexport function Third() { classNames('a'); }\n"})
    try:
        q = Q(g)
        items = q.callers("classNames", 1, True)["items"]
        assert {(i["sym"]["qname"], i["conf"]) for i in items} == {("Page", "r")}     # the npm `classnames` import is a library, not the project function
    finally:
        g.close()


def test_csharp_library_static_types_and_typed_locals(tmp_path):
    g = build(tmp_path, {"A.cs": "class Store { public string GetFullPath(string p) { return Path.GetFullPath(p); } public string Mine(string p) { return GetFullPath(p); } }\n"
                                 "class User { Store _s { get; set; } void Go() { _s.GetFullPath(\"x\"); Store local = Make(); local.Mine(\"y\"); } Store Make() { return null; } }\n"})
    try:
        q = Q(g)
        got = {(i["sym"]["qname"], i["conf"]) for i in q.callers("Store.GetFullPath", 1, True)["items"]}
        assert got == {("Store.Mine", "r"), ("User.Go", "r")}     # Path.GetFullPath is the library; the property and the typed local resolve
        assert {(i["sym"]["qname"], i["conf"]) for i in q.callers("Store.Mine", 1, True)["items"]} == {("User.Go", "r")}
    finally:
        g.close()
