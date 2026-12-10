"""`graph context` / `graph contract`: one call with outline, DTO fields, table columns, entity, client interface and tests."""
import json
import time
from pathlib import Path

import pytest

from vetgate.graph import context as CX
from vetgate.graph.cli import main as gmain
from vetgate.graph.store import Graph

SQL = """CREATE TABLE orders (
    id bigint PRIMARY KEY,
    customer_name text NOT NULL,
    total_cents integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL
);
"""
CS_DB = """namespace App;
public class AppDb : DbContext {
    public DbSet<Order> Orders => Set<Order>();
}
"""
CS_ENTITY = """namespace App.Data;
public class Order
{
    public long Id { get; set; }
    public string CustomerName { get; set; } = null!;
    public int TotalCents { get; set; }
    public DateTime CreatedAt { get; set; }
}
"""
CS_EP = """namespace App;
public record CreateOrderRequest(string CustomerName, int TotalCents);

public static class OrderEndpoints {
    public static void Map(IEndpointRouteBuilder app) {
        app.MapGet("/v2/orders/{id:long}", GetOrder);
        app.MapPost("/v2/orders", Create);
    }
    public static async Task<IResult> GetOrder(long id, AppDb db) {
        var o = await db.Orders.Where(x => x.Id == id).FirstOrDefaultAsync();
        return Results.Ok(new { o.Id, o.CustomerName, total = o.TotalCents, createdAt = o.CreatedAt });
    }
    public static async Task<IResult> Create(CreateOrderRequest body, AppDb db) {
        var o = new Order { CustomerName = body.CustomerName, TotalCents = body.TotalCents };
        db.Orders.Add(o);
        await db.SaveChangesAsync();
        return Results.Ok(new { o.Id });
    }
}
"""
CS_TEST = """namespace App.Tests;
public class OrderEndpointsTests {
    [Fact]
    public async Task Create_saves_the_order() {
        var r = await OrderEndpoints.Create(new CreateOrderRequest("a", 1), null);
    }
    static Task<IResult> GetAsync(long id) => OrderEndpoints.GetOrder(id, null);
}
"""
TS_CLIENT = """export async function apiFetch<T>(path: string, options?: any): Promise<T> {
  const res = await fetch(path, { ...options });
  return res.json();
}
"""
TS_ORDERS = """import { apiFetch } from './client';

export interface OrderView {
  id: number;
  customerName: string;
  total: number;
  createdAt: string;
  note?: string | null;
}

export type CreateOrder = {
  customerName: string;
  totalCents: number;
};

export function getOrder(id: number) {
  return apiFetch<OrderView>(`/v2/orders/${id}`);
}
export function createOrder(o: CreateOrder) {
  return apiFetch<{ id: number }>('/v2/orders', { method: 'POST', body: JSON.stringify(o) });
}
"""
TS_TEST = """import { getOrder } from '../api/orders';
describe('orders', () => { it('gets one', () => { getOrder(1); }); });
"""


def mk(tmp: Path, files: dict):
    for p, t in files.items():
        f = tmp / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t, encoding="utf-8")


@pytest.fixture(scope="module")
def proj(tmp_path_factory):
    root = tmp_path_factory.mktemp("ctx")
    mk(root, {"db/001_orders.sql": SQL, "api/AppDb.cs": CS_DB, "api/Data/Order.cs": CS_ENTITY, "api/OrderEndpoints.cs": CS_EP,
              "tests/OrderEndpointsTests.cs": CS_TEST, "web/api/client.ts": TS_CLIENT, "web/api/orders.ts": TS_ORDERS,
              "web/__tests__/orders.test.ts": TS_TEST})
    g = Graph(root)
    g.update()
    yield g, root
    g.close()


def test_field_readers():
    class S:
        def __init__(self, files):
            self.files = files

        def lines(self, p):
            return self.files[p].splitlines()
    src = S({"a.cs": CS_ENTITY, "b.cs": CS_EP, "c.ts": TS_ORDERS})
    ent = {"path": "a.cs", "start": 2, "end": 8, "kind": "class", "name": "Order"}
    assert [n for n, _ in CX.cs_fields(src, ent)] == ["Id", "CustomerName", "TotalCents", "CreatedAt"]
    rec = {"path": "b.cs", "start": 2, "end": 2, "kind": "record", "name": "CreateOrderRequest"}
    assert CX.cs_fields(src, rec) == [("CustomerName", "string"), ("TotalCents", "int")]
    tt = CX.ts_types(src, "c.ts")
    assert [f for f, _ in tt["OrderView"][2]] == ["id", "customerName", "total", "createdAt", "note?"]
    assert [f for f, _ in tt["CreateOrder"][2]] == ["customerName", "totalCents"]
    shapes = CX.anon_shapes("return Results.Ok(new { o.Id, o.CustomerName, total = o.TotalCents, x = new { a = 1 } });")
    assert shapes[0][1] == ["Id", "CustomerName", "total", "x"]


def test_context_of_a_handler_has_dto_table_entity_and_tests(proj):
    g, _ = proj
    out = CX.context(g, "OrderEndpoints.Create")
    assert out.startswith("context method OrderEndpoints.Create")
    assert "CreateOrderRequest" in out and "CustomerName:string" in out          # request DTO with its fields
    assert "orders w" in out and "customer_name text" in out                    # table reached + schema columns with types
    assert "entity Order" in out                                                 # mapped entity
    assert "OrderEndpointsTests.Create_saves_the_order" in out                   # test that calls it
    assert "*" in out.split("outline", 1)[1].split("\n", 1)[0]                   # the target is marked in its class outline
    assert CX.fmt.tokens(out) <= CX.DEFAULT_TOKENS


def test_context_lists_test_helpers_that_call_the_target(proj):
    g, _ = proj
    out = CX.context(g, "OrderEndpoints.GetOrder")
    assert "OrderEndpointsTests.GetAsync" in out                                # not a [Fact], but test code that calls it


def test_context_of_a_ts_file_lists_interfaces_and_tests(proj):
    g, _ = proj
    out = CX.context(g, "web/api/orders.ts")
    assert out.startswith("context file web/api/orders.ts")
    assert "OrderView" in out and "customerName:string" in out and "CreateOrder" in out
    assert "orders.test.ts" in out


def test_context_unknown_target(proj):
    g, _ = proj
    assert CX.context(g, "NoSuchThing").startswith("none")


def test_contract_table_side_by_side(proj):
    g, _ = proj
    out = CX.contract(g, "orders")
    assert out.startswith("contract table orders")
    assert "sql orders" in out and "entity Order" in out
    row = next(l for l in out.splitlines() if l.strip().startswith("customer_name"))
    assert "CustomerName" in row and "customerName" in row                       # sql | entity | ts on one row
    assert "ts OrderView" in out


def test_contract_route_shows_handler_shape_and_ts(proj):
    g, _ = proj
    out = CX.contract(g, "GET /v2/orders/{id}")
    assert "-> OrderEndpoints.GetOrder" in out and "new{" in out
    assert "ts OrderView" in out and "sql orders" in out
    assert "(no col) | - | - | note?" in out                                    # a client field nothing else backs
    assert "(no col) | - | total | total" in out                               # renamed in the response, same in TS


def test_contract_none(proj):
    g, _ = proj
    assert CX.contract(g, "nothing_like_this").startswith("none")
    assert CX.contract(g, "GET /v9/none").startswith("none")


def test_cli_and_mcp_expose_both(proj, capsys):
    g, root = proj
    assert gmain(["context", "OrderEndpoints.GetOrder", "--root", str(root)]) == 0
    assert "context method OrderEndpoints.GetOrder" in capsys.readouterr().out
    assert gmain(["contract", "orders", "--root", str(root)]) == 0
    assert "side by side" in capsys.readouterr().out
    from vetgate.graph.mcp import Server, tool_list
    assert {"context", "contract"} <= set(tool_list()[0]["inputSchema"]["properties"]["cmd"]["enum"])
    text, bad = Server(root).call("graph", {"cmd": "contract", "target": "orders"})
    assert not bad and "sql orders" in text


def test_fast_on_built_graph(proj):
    g, _ = proj
    t = time.perf_counter()
    CX.context(g, "OrderEndpoints.Create")
    CX.contract(g, "orders")
    assert time.perf_counter() - t < 1.0


def test_budget_is_a_cap(proj):
    g, _ = proj
    for out in (CX.context(g, "OrderEndpoints.Create", max_tokens=150), CX.contract(g, "orders", max_tokens=150)):
        assert CX.fmt.tokens(out) <= 150 and "more lines (--max-tokens 300)" in out
