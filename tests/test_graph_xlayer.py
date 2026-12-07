"""Cross-layer graph: UI call -> route -> handler -> table. Small fixtures per language; exact vs heuristic marks; incremental update."""
import os
import sqlite3
import time
from pathlib import Path

import pytest

from vetgate.graph import xlayer as X
from vetgate.graph.cli import main as gmain
from vetgate.graph.store import Graph

CS_CTX = """namespace App;
public class AppDb : DbContext {
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Customer> Customers { get; set; }
    protected override void OnModelCreating(ModelBuilder mb) {
        mb.Entity<Customer>(e => { e.ToTable("clients"); });
    }
}
"""
CS_EP = """namespace App;
public static class OrderEndpoints {
    public static void Map(IEndpointRouteBuilder app) {
        app.MapGet("/v2/orders/{id:long}", GetOrder);
        app.MapPost("/v2/orders", Create);
        app.MapGet("/v2/clients", async (AppDb db) => await db.Customers.ToListAsync());
    }
    static async Task<IResult> GetOrder(long id, AppDb db) {
        var o = await db.Orders.Where(x => x.Id == id).FirstOrDefaultAsync();
        var n = await db.Database.SqlQuery<int>($@"SELECT COUNT(*) FROM audit_log a WHERE a.order_id = {id}").ToListAsync();
        return Results.Ok(o);
    }
    static async Task<IResult> Create(Order o, AppDb db) {
        db.Orders.Add(o);
        await db.Database.ExecuteSqlRawAsync("INSERT INTO audit_log (order_id) VALUES (1)");
        await db.SaveChangesAsync();
        return Results.Ok();
    }
}
"""
SQL = "CREATE TABLE IF NOT EXISTS orders (id bigint);\nCREATE TABLE audit_log (order_id bigint);\nCREATE TABLE clients (id int);\n-- CREATE TABLE ghost (x int)\n"
TS_CLIENT = """const API_BASE = import.meta.env.VITE_API;
export async function apiFetch<T>(path: string, options?: any): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, { ...options });
  return res.json();
}
export async function apiFetchFresh<T>(path: string, options?: any): Promise<T> {
  return await apiFetch<T>(path, options);
}
"""
TS_ORDERS = """import { apiFetch, apiFetchFresh } from './client';
export function useOrder(id: number) {
  return apiFetch(`/v2/orders/${id}`);
}
export function createOrder(o: any) {
  return apiFetchFresh('/v2/orders', { method: 'POST' });
}
export function listClients() {
  return apiFetch('/v2/clients');
}
export function oldCall() {
  return apiFetch('/api/v2/orders');
}
export function gone() {
  return apiFetch('/v2/nothing-here');
}
"""
TS_PAGE = """import { useOrder } from '../api/orders';
export function OrderPage() { const q = useOrder(1); return q; }
"""


def mk(tmp: Path, files: dict):
    for p, t in files.items():
        f = tmp / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t, encoding="utf-8")


@pytest.fixture
def xproj(tmp_path):
    mk(tmp_path, {"api/AppDb.cs": CS_CTX, "api/OrderEndpoints.cs": CS_EP, "db/001.sql": SQL,
                  "web/api/client.ts": TS_CLIENT, "web/api/orders.ts": TS_ORDERS, "web/pages/OrderPage.tsx": TS_PAGE})
    g = Graph(tmp_path)
    g.update()
    yield g, tmp_path
    g.close()


def cli(capsys, *argv):
    assert gmain(list(argv)) == 0
    return capsys.readouterr().out


def tabs(g):
    return {r[0]: r[1] for r in g.db.execute("SELECT name,defined FROM x_tab")}


def test_url_templates_and_route_keys_normalize_params_and_base():
    assert X.route_key("/v2/orgs/{orgId:guid}/x/{*rest}") == "/v2/orgs/{}/x/**"
    assert X.route_key("/api/:id/items") == "/api/{}/items"
    assert X.route_key("/api/[id]/[...slug]") == "/api/{}/**"
    P = lambda *p: [("l" if k == "l" else "v", v) for k, v in p]  # noqa: E731
    assert X.key_from_parts(P(("v", "API_BASE"), ("l", "/v2/ad-users"), ("v", "qs(x)"))) == "/v2/ad-users"          # glued suffix is not a param
    assert X.key_from_parts(P(("l", "/v2/orgs/"), ("v", "id"), ("l", "/users?x=1"))) == "/v2/orgs/{}/users"
    assert X.key_from_parts(P(("l", "https://h.example/a/b#c"))) == "/a/b"
    assert X.key_from_parts(P(("v", "x"))) is None


def test_sql_scan_reads_writes_and_ignores_cte_and_extract():
    uses, defs = X.sql_scan("WITH c AS (SELECT 1 FROM t1) INSERT INTO t2 (a) SELECT EXTRACT(year FROM d) FROM c, t3 x")
    assert ("t2", "w") in uses and ("t1", "r") in uses and ("t3", "r") in uses and ("c", "r") not in uses
    uses, _ = X.sql_scan("DELETE FROM xx WHERE id IN (SELECT id FROM yy); UPDATE ONLY zz AS q SET a = 1")
    assert {("xx", "w"), ("yy", "r"), ("zz", "w")} <= set(uses) and ("xx", "r") not in uses
    assert X.sql_scan("CREATE TABLE IF NOT EXISTS s.foo (a int); DROP TABLE bar")[1][0][:2] == ("foo", "c")


def test_tables_are_nodes_defined_by_sql_and_mapped_by_ef(xproj):
    g, _ = xproj
    t = tabs(g)
    assert t["orders"] == 1 and t["audit_log"] == 1 and t["clients"] == 1     # Customer -> ToTable("clients"), Orders via DbSet name validated by the SQL file
    assert "ghost" not in t                                                  # commented out


def test_table_query_names_writers_readers_and_ui(xproj, capsys):
    g, root = xproj
    out = cli(capsys, "table", "orders", "--root", str(root))
    assert "table orders" in out and "w1" in out
    assert "Create" in out and "GetOrder" in out and "@rt" in out
    assert "ui " in out and "useOrder" in out and "createOrder" in out       # UI call sites reached through the routes
    out = cli(capsys, "table", "audit_log", "--root", str(root))
    assert "Create" in out and "GetOrder" in out                              # raw SQL: write in Create, read in GetOrder


def test_route_lists_tables_and_ui_callers_with_marks(xproj, capsys):
    g, root = xproj
    out = cli(capsys, "route", "POST /v2/orders", "--root", str(root))
    assert "rw:orders" in out or "w:orders" in out
    assert "w:audit_log" in out
    assert "createOrder" in out                                              # wrapper chain apiFetchFresh -> apiFetch -> fetch
    out = cli(capsys, "route", "/v2/clients", "--root", str(root))
    assert "r:clients" in out and "listClients" in out                       # inline lambda handler owns its DbSet access
    out = cli(capsys, "route", "/v2/orders", "--root", str(root), "--ctx", "0")
    assert "oldCall" not in out and "heuristic" in out                       # prefix-adjusted call is hidden behind --all, never shown as certain
    out = cli(capsys, "route", "/v2/orders", "--root", str(root), "--all")
    assert "~" in out and "oldCall" in out


def test_unmatched_client_call_makes_no_edge(xproj):
    g, _ = xproj
    assert g.db.execute("SELECT COUNT(*) FROM x_http h WHERE h.key='/v2/nothing-here' AND EXISTS(SELECT 1 FROM x_edge e WHERE e.kind='c' AND e.ref=h.rowid)").fetchone()[0] == 0


def test_path_from_screen_to_table(xproj, capsys):
    g, root = xproj
    out = cli(capsys, "path", "web/pages/OrderPage.tsx", "orders", "--root", str(root))
    assert "OrderPage" in out and "useOrder" in out and "GetOrder" in out and "-> table orders" in out and "<http" in out
    assert "no path" in cli(capsys, "path", "web/pages/OrderPage.tsx", "clients", "--root", str(root))


def test_incremental_edit_either_side_updates_edges(xproj, capsys):
    g, root = xproj
    time.sleep(0.02)
    (root / "web/api/orders.ts").write_text(TS_ORDERS.replace("'/v2/clients'", "'/v2/clients2'"), encoding="utf-8")   # client side moves
    g.update()
    assert "listClients" not in cli(capsys, "route", "/v2/clients", "--root", str(root))
    (root / "api/OrderEndpoints.cs").write_text(CS_EP.replace('"/v2/clients"', '"/v2/clients2"'), encoding="utf-8")        # server side follows
    g.update()
    out = cli(capsys, "route", "/v2/clients2", "--root", str(root))
    assert "listClients" in out and "r:clients" in out
    (root / "db/001.sql").write_text(SQL + "CREATE TABLE extra (a int);\n", encoding="utf-8")
    g.update()
    assert tabs(g).get("extra") == 1
    (root / "api/OrderEndpoints.cs").unlink()
    g.update()
    assert g.db.execute("SELECT COUNT(*) FROM x_edge").fetchone()[0] == 0 or "Create" not in cli(capsys, "table", "orders", "--root", str(root))


def test_old_schema_database_is_refused_not_silently_empty(tmp_path):
    p = tmp_path / "old.db"
    db = sqlite3.connect(str(p))
    db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
    db.execute("INSERT INTO meta VALUES('schema','2')")
    db.execute("CREATE TABLE refs(id INTEGER, name_id INTEGER)")
    db.commit()
    db.close()
    with pytest.raises(RuntimeError, match="format"):
        Graph(tmp_path, db=p)


PRISMA = 'model Booking {\n  id Int @id\n  @@map("bookings")\n}\nmodel User { id Int @id }\n'
TS_SVC = """import { prisma } from './db';
export async function cancel(id: number) {
  await prisma.booking.update({ where: { id }, data: {} });
  return prisma.user.findMany();
}
"""
TS_SRV = """const app = require('express')();
import { cancel } from './svc';
app.post('/api/bookings/:id/cancel', cancel);
"""
TS_FE = """export function doCancel(id) { return fetch(`/api/bookings/${id}/cancel`, { method: 'POST' }); }
export function other() { return axios.get('/api/nothing'); }
"""


def test_prisma_express_fetch(tmp_path, capsys):
    mk(tmp_path, {"prisma/schema.prisma": PRISMA, "srv/svc.ts": TS_SVC, "srv/routes.ts": TS_SRV, "web/c.ts": TS_FE})
    g = Graph(tmp_path)
    g.update()
    g.close()
    t = tabs(Graph(tmp_path, create=False))
    assert t["bookings"] == 1 and t["user"] == 1                              # @@map wins, default = model name
    out = cli(capsys, "table", "bookings", "--root", str(tmp_path))
    assert "cancel" in out and " w" in out and "doCancel" in out
    out = cli(capsys, "route", "cancel", "--root", str(tmp_path))
    assert "w:bookings" in out and "r:user" in out and "doCancel" in out


SEQ = """import { Model } from 'sequelize';
class Product extends Model {}
export function init(sequelize) {
  Product.init({ name: 'x' }, { tableName: 'Products', sequelize });
}
export { Product as ProductModel };
"""
SEQ_USE = """const app = require('express')();
import { ProductModel } from './model';
function list(req, res) { return ProductModel.findAll(); }
app.get('/api/Products', list);
"""
SEQ_FE = """export class ProductService {
  private readonly host = this.hostServer + '/api/Products';
  find() { return this.http.get(this.host + '/'); }
}
"""


def test_sequelize_model_table_and_angular_class_constant(tmp_path, capsys):
    mk(tmp_path, {"models/model.ts": SEQ, "routes/p.ts": SEQ_USE, "front/product.service.ts": SEQ_FE})
    g = Graph(tmp_path)
    g.update()
    g.close()
    assert "Products" .lower() in tabs(Graph(tmp_path, create=False))
    out = cli(capsys, "route", "/api/Products", "--root", str(tmp_path))
    assert "r:products" in out and "find" in out


def test_xlayer_stats_and_budget(xproj, capsys):
    g, root = xproj
    out = cli(capsys, "table", "orders", "--root", str(root), "--max-tokens", "40")
    assert len(out) / 4 <= 40 + 2


def _line_of(text, needle):
    return next(i for i, l in enumerate(text.splitlines(), 1) if needle in l)


def test_exact_lines_of_each_hop_and_they_follow_edits(xproj, capsys):
    g, root = xproj
    root = str(root)
    out = cli(capsys, "table", "orders", "--root", root)
    assert f"@{_line_of(CS_EP, 'db.Orders.Add')}" in out                       # the data-access statement (writer)
    assert f"@{_line_of(CS_EP, 'db.Orders.Where')}" in out                     # (reader)
    assert f"@{_line_of(TS_ORDERS, 'apiFetch(`/v2/orders/')}" in out           # the UI call line
    assert f"GetOrder@{_line_of(CS_EP, 'MapGet(\"/v2/orders/')}" in out or f"@{_line_of(CS_EP, 'MapGet(\"/v2/orders/')}" in out   # route declaration
    out = cli(capsys, "route", "POST /v2/orders", "--root", root)
    assert f"w:audit_log(order_id)@{_line_of(CS_EP, 'INSERT INTO audit_log')}" in out and f"createOrder@{_line_of(TS_ORDERS, 'apiFetchFresh(')}" in out
    out = cli(capsys, "path", "web/pages/OrderPage.tsx", "audit_log", "--root", root)
    assert f"@{_line_of(TS_ORDERS, 'apiFetch(`/v2/orders/')}" in out and f"@{_line_of(CS_EP, 'SELECT COUNT')}" in out
    # edit: push everything down 3 lines on both sides, lines must follow
    time.sleep(0.02)
    (Path(root) / "web/api/orders.ts").write_text("// a\n// b\n// c\n" + TS_ORDERS, encoding="utf-8")
    (Path(root) / "api/OrderEndpoints.cs").write_text("// a\n// b\n// c\n" + CS_EP, encoding="utf-8")
    g.update()
    out = cli(capsys, "route", "POST /v2/orders", "--root", root)
    assert f"w:audit_log(order_id)@{_line_of(CS_EP, 'INSERT INTO audit_log') + 3}" in out and f"createOrder@{_line_of(TS_ORDERS, 'apiFetchFresh(') + 3}" in out


def test_snippets_exact_line_context_budget_and_off(xproj, capsys):
    g, root = xproj
    root = str(root)
    out = cli(capsys, "path", "web/pages/OrderPage.tsx", "audit_log", "--root", root)
    ln = _line_of(CS_EP, "SELECT COUNT")
    assert f">{ln}| " in out and "SELECT COUNT(*) FROM audit_log" in out and f" {ln - 1}| " in out      # target marked, context around it
    assert out.count(f">{_line_of(TS_ORDERS, 'apiFetch(`/v2/orders/')}|") == 1                         # once per distinct location
    assert "SELECT COUNT" not in cli(capsys, "path", "web/pages/OrderPage.tsx", "audit_log", "--root", root, "--ctx", "0")
    out = cli(capsys, "table", "orders", "--root", root, "--max-tokens", "300")
    assert len(out) / 4 <= 300 + 2
    assert ">" in out or "snippets omitted" in out
    out = cli(capsys, "table", "orders", "--root", root, "--ctx", "1")
    assert "db.Orders.Add" in out
    # fresh from the working tree: edit the file, the snippet follows without any update
    p = Path(root) / "api/OrderEndpoints.cs"
    p.write_text(p.read_text(encoding="utf-8").replace("db.Orders.Add(o);", "db.Orders.Add(o); /*edited*/"), encoding="utf-8")
    assert "/*edited*/" in cli(capsys, "table", "orders", "--root", root, "--ctx", "1")


TS_SCREEN = """import { useOrder } from '@/api/orders';
export function OrdersScreen() {
  const m = useOrder(1);
  const reload = () => m.refetch();
  return reload;
}
"""


def test_table_node_has_mapping_sites_and_ui_callers_with_use_lines(xproj, capsys):
    g, root = xproj
    mk(root, {"web/tsconfig.app.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}', "web/components/Orders.tsx": TS_SCREEN})
    g.update()
    out = cli(capsys, "table", "orders", "--root", str(root), "--ctx", "0")
    assert f"set Order -> orders @{_line_of(CS_CTX, 'DbSet<Order>')}" in out                      # convention-named set, entity differs from the table name
    assert f"def -> orders @{_line_of(SQL, 'orders')}" in out                                      # CREATE TABLE site
    out = cli(capsys, "table", "clients", "--root", str(root), "--ctx", "0")
    assert f"map Customer -> clients @{_line_of(CS_CTX, 'ToTable')}" in out                       # explicit mapping site
    out = cli(capsys, "table", "orders", "--root", str(root), "--ctx", "0")
    assert "ui2 OrdersScreen <useOrder @3/4" in out                                              # screen that uses the data hook: the call, then the use of its result (alias via tsconfig.app.json)
    out = cli(capsys, "route", "GET /v2/orders/{id", "--root", str(root), "--ctx", "0")
    assert "@scr" in out and "OrdersScreen@3/4" in out


COLS_SQL = ("CREATE TABLE work_tasks (id bigint primary key, status text, updated_at timestamptz, title text);\n"
            "ALTER TABLE work_tasks ADD COLUMN IF NOT EXISTS owner_id bigint;\n")
COLS_CS = """namespace App;
public class TaskApi {
    public static void Map(IEndpointRouteBuilder app) {
        app.MapPost("/v2/tasks/close", Close);
        app.MapGet("/v2/tasks", List);
        app.MapPut("/v2/tasks/title", Rename);
    }
    static async Task<IResult> Close(long id, AppDb db) {
        await db.Database.ExecuteSqlRawAsync("UPDATE work_tasks SET status = 'closed', updated_at = now() WHERE id = @id");
        return Results.Ok();
    }
    static async Task<IResult> List(AppDb db) {
        var r = await db.Database.SqlQuery<Row>($"SELECT id, title FROM work_tasks WHERE status = 'open'").ToListAsync();
        return Results.Ok(r);
    }
    static async Task<IResult> Rename(long id, string t, AppDb db) {
        var row = await db.WorkTasks.FirstAsync(x => x.Id == id);
        row.Title = t;
        row.Bogus = 1;
        await db.SaveChangesAsync();
        return Results.Ok();
    }
}
public class AppDb : DbContext {
    public DbSet<WorkTask> WorkTasks { get; set; }
}
"""
COLS_TS = """import { prisma } from './db';
export async function bump(id: number) {
  return prisma.ticket.update({ where: { id }, data: { state: 'x', touchedAt: new Date() } });
}
export async function peek() {
  return prisma.ticket.findMany({ select: { id: true, state: true } });
}
"""
COLS_PRISMA = "model Ticket {\n  id Int @id\n  state String\n  touchedAt DateTime @map(\"touched_at\")\n}\n"


def test_columns_per_access_exact_unsure_and_filter(tmp_path, capsys):
    mk(tmp_path, {"db/001.sql": COLS_SQL, "api/TaskApi.cs": COLS_CS, "js/t.ts": COLS_TS, "js/schema.prisma": COLS_PRISMA})
    g = Graph(tmp_path)
    g.update()
    g.close()
    out = cli(capsys, "table", "work_tasks", "--root", str(tmp_path), "--ctx", "0")
    assert "w(status,updated_at)" in out                      # SQL text: UPDATE ... SET left-hand sides
    assert "r(id,title,status)" in out or "r(id,title" in out  # SELECT list + WHERE, checked against the table's known columns
    assert "wr(title)@" in out and "Bogus" not in out and "bogus" not in out   # EF member assignment; a name the table does not have is dropped
    out = cli(capsys, "table", "work_tasks", "--col", "updated_at", "--root", str(tmp_path), "--ctx", "0")
    assert "Close" in out and "List" not in out and "Rename" not in out and "col=updated_at" in out
    out = cli(capsys, "route", "POST /v2/tasks/close", "--root", str(tmp_path), "--ctx", "0")
    assert "w:work_tasks(status,updated_at)" in out
    out = cli(capsys, "table", "ticket", "--root", str(tmp_path), "--ctx", "0")      # Prisma model Ticket (table ticket); columns from schema.prisma
    assert "w~(state,touched_at)" in out and "r~(id,state)" in out


def test_columns_follow_edits_incrementally(tmp_path, capsys):
    mk(tmp_path, {"db/001.sql": COLS_SQL, "api/TaskApi.cs": COLS_CS})
    g = Graph(tmp_path)
    g.update()
    g.close()
    (tmp_path / "api/TaskApi.cs").write_text(COLS_CS.replace("status = 'closed', updated_at = now()", "title = 'x'"), encoding="utf-8")
    g = Graph(tmp_path)
    g.update(["api/TaskApi.cs"])
    g.close()
    out = cli(capsys, "table", "work_tasks", "--col", "updated_at", "--root", str(tmp_path), "--ctx", "0")
    assert "Close" not in out
    (tmp_path / "db/001.sql").write_text(COLS_SQL.replace("title text", "title text, extra int"), encoding="utf-8")
    g = Graph(tmp_path)
    g.update(["db/001.sql"])
    assert g.db.execute("SELECT 1 FROM x_col WHERE col='extra'").fetchone()
    g.close()


TRPC_SRV = """import { router, authedProcedure } from '../trpc';
export const bookingsRouter = router({
  get: authedProcedure.input(z).query(async ({ ctx }) => {
    const { getHandler } = await import('./get.handler');
    return getHandler(ctx);
  }),
  cancel: authedProcedure.mutation(async ({ ctx }) => cancelHandler(ctx)),
});
export const meRouter = router({
  get: authedProcedure.query(async () => 1),
});
"""
TRPC_APP = """import { router } from '../trpc';
import { bookingsRouter } from './bookings';
import { meRouter } from './me';
export const viewerRouter = router({ bookings: bookingsRouter, me: meRouter });
export const appRouter = router({ viewer: viewerRouter });
"""
PRISMA_BOOKING = "model Booking {\n  id Int @id\n  title String\n}\n"
TRPC_HANDLER = "import { prisma } from './db';\nexport async function getHandler(ctx) { return prisma.booking.findMany({ select: { id: true, title: true } }); }\n"
TRPC_UI = """import { trpc } from '../trpc';
export function BookingList() {
  const q = trpc.viewer.bookings.get.useQuery({});
  const c = trpc.viewer.bookings.cancel.useMutation();
  const m = trpc.viewer.me.get.useQuery();
  return q;
}
"""
GQL_SRV = """export const resolvers = {
  Query: { users: (_, a, ctx) => ctx.db.user.findMany(), user(_, a) { return null; } },
  Mutation: { addUser: async (_, a, ctx) => ctx.db.user.create({ data: { name: a.name } }) },
};
"""
GQL_UI = """import { gql, useQuery, useMutation } from '@apollo/client';
const GET_USERS = gql`query GetUsers($n: Int) { users(first: $n) { id name } }`;
const ADD = gql`mutation { addUser(name: "x") { id } }`;
export function UserList() {
  const { data } = useQuery(GET_USERS);
  const [add] = useMutation(ADD);
  return data;
}
"""
NSWAG = """public partial class OrdersClient {
    public async Task<Order> GetOrderAsync(long id) {
        var urlBuilder_ = new System.Text.StringBuilder();
        urlBuilder_.Append("v2/orders/{id}");
        using var request_ = new HttpRequestMessage();
        request_.Method = new HttpMethod("GET");
        return null;
    }
}
"""


def test_trpc_graphql_and_generated_clients_link_ui_to_handlers(tmp_path, capsys):
    mk(tmp_path, {"srv/bookings.ts": TRPC_SRV, "srv/app.ts": TRPC_APP, "srv/get.handler.ts": TRPC_HANDLER, "srv/schema.prisma": PRISMA_BOOKING, "web/List.tsx": TRPC_UI,
                  "gq/resolvers.js": GQL_SRV, "gq/UserList.tsx": GQL_UI, "api/OrdersClient.cs": NSWAG, "api/OrderEndpoints.cs": CS_EP, "db/001.sql": SQL})
    g = Graph(tmp_path)
    g.update()
    g.close()
    out = cli(capsys, "route", "get", "--root", str(tmp_path), "--ctx", "0", "--all")
    assert "BookingList" in out                                           # trpc.viewer.bookings.get.useQuery -> bookingsRouter.get (mounted as viewer.bookings)
    st = Graph(tmp_path)
    x = {r[0]: r[1] for r in st.db.execute("SELECT 'a', 1")}
    import json
    s = json.loads(st.db.execute("SELECT v FROM meta WHERE k='xstats'").fetchone()[0])
    st.close()
    assert s["rpc_found"] == 3 and s.get("rpc_e", 0) == 3                  # me.get must not bind to bookings.get and vice versa
    out = cli(capsys, "table", "booking", "--root", str(tmp_path), "--ctx", "0")
    assert "BookingList" in out                                           # table <- getHandler <- route <- screen
    assert s["gql_found"] == 2 and s.get("gql_e", 0) == 2
    out = cli(capsys, "route", "users", "--root", str(tmp_path), "--ctx", "0", "--all")
    assert "UserList" in out
    out = cli(capsys, "route", "GET /v2/orders", "--root", str(tmp_path), "--ctx", "0", "--all")
    assert "GetOrderAsync" in out                                         # NSwag-style client: URL in urlBuilder_.Append, verb in HttpMethod("GET")


RTN_SQL = """CREATE TABLE tasks (id bigint, status text);
CREATE TABLE audit (task_id bigint);
CREATE OR REPLACE FUNCTION close_task(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE tasks SET status = 'closed' WHERE id = p_id;
  INSERT INTO audit(task_id) VALUES (p_id);
END; $$ LANGUAGE plpgsql;
CREATE VIEW open_tasks AS SELECT * FROM tasks WHERE status = 'open';
CREATE TRIGGER trg_audit AFTER UPDATE ON tasks FOR EACH ROW EXECUTE FUNCTION close_task(1);
INSERT INTO audit(task_id) VALUES (0);
"""
RTN_CS = """namespace App;
public static class TaskApi {
    public static void Map(IEndpointRouteBuilder app) {
        app.MapPost("/v2/tasks/close", Close);
        app.MapGet("/v2/tasks/open", Open);
        app.MapPost("/v2/tasks/proc", Proc);
    }
    static async Task<IResult> Close(long id, AppDb db) {
        await db.Database.ExecuteSqlRawAsync("SELECT close_task({0})", id);
        return Results.Ok();
    }
    static async Task<IResult> Open(AppDb db) {
        var r = await db.Database.SqlQueryRaw<Row>("SELECT * FROM open_tasks").ToListAsync();
        return Results.Ok(r);
    }
    static async Task<IResult> Proc(AppDb db) {
        using var cmd = new SqlCommand("sp_purge", conn) { CommandType = CommandType.StoredProcedure };
        return Results.Ok();
    }
}
"""
RTN_PROC = "CREATE PROCEDURE sp_purge AS\nBEGIN\n  DELETE FROM audit WHERE task_id < 10;\nEND\nGO\n"


def test_routines_views_triggers_are_nodes_with_table_edges_and_code_calls(tmp_path, capsys):
    mk(tmp_path, {"db/001.sql": RTN_SQL, "db/002.sql": RTN_PROC, "api/TaskApi.cs": RTN_CS})
    g = Graph(tmp_path)
    g.update()
    g.close()
    out = cli(capsys, "table", "close_task", "--root", str(tmp_path), "--ctx", "0")
    assert "function close_task" in out and "def -> close_task" in out and "Close" in out       # the routine is a node; the endpoint that calls it is listed
    out = cli(capsys, "table", "tasks", "--root", str(tmp_path), "--ctx", "0")
    assert "fn close_task" in out and "POST /v2/tasks/close@4" in out                            # the table is written through the function; its route is reached
    assert "view open_tasks" in out or "open_tasks" in out
    out = cli(capsys, "route", "POST /v2/tasks/close", "--root", str(tmp_path), "--ctx", "0")
    assert "w:tasks" in out and "w:audit" in out and "x:close_task" in out                         # route -> routine -> tables
    out = cli(capsys, "route", "GET /v2/tasks/open", "--root", str(tmp_path), "--ctx", "0")
    assert "r:open_tasks" in out and "r:tasks" in out                                              # a view reaches its base table
    out = cli(capsys, "route", "POST /v2/tasks/proc", "--root", str(tmp_path), "--ctx", "0")
    assert "x:sp_purge" in out and "w:audit" in out                                                # CommandType.StoredProcedure
    out = cli(capsys, "table", "audit", "--root", str(tmp_path), "--ctx", "0")
    assert "mig1" in out and "mig create@2+data@10" in out                                         # the loose INSERT in a .sql script is migration data, at its own line


def test_sql_alters_and_migration_history(tmp_path):
    from vetgate.graph import xlayer as X
    from vetgate.graph.xquery import _natural
    sql = ("-- ALTER TABLE ignored_in_comment ADD x int;\nALTER TABLE IF EXISTS public.orders ADD COLUMN note text;\n"
           "CREATE UNIQUE INDEX ix_o ON orders (note);\nCREATE POLICY p ON ONLY orders USING (true);\n")
    got = [(t, sql[:o].count("\n") + 1) for t, o in X.sql_alters(sql)]
    assert got == [("orders", 2), ("orders", 3), ("orders", 4)]
    assert sorted(["10_b.sql", "9_a.sql", "20240101_c.sql"], key=_natural) == ["9_a.sql", "10_b.sql", "20240101_c.sql"]
    from vetgate.graph.store import Graph
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "001_init.sql").write_text("CREATE TABLE orders (id int);\n")
    (tmp_path / "db" / "002_note.sql").write_text("ALTER TABLE orders ADD COLUMN note text;\n")
    (tmp_path / "db" / "seed.sql").write_text("INSERT INTO orders VALUES (1);\n")
    g = Graph(tmp_path)
    g.update()
    g.db.commit()
    from vetgate.graph.query import Q
    from vetgate.graph.xquery import XQ
    migs, nxt = XQ(Q(g)).migrations("orders")
    assert [(p, k) for p, k, *_ in migs] == [("db/001_init.sql", "c"), ("db/002_note.sql", "a"), ("db/seed.sql", "w")]
    assert nxt == ("db", "db/002_note.sql")
