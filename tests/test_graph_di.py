"""Program.cs / Startup.cs registrations in the graph: DI container registrations (`where`) and minimal-API routes (`route`)."""
from pathlib import Path

import pytest

from vetgate.graph.cli import run_query
from vetgate.graph.extract import extract
from vetgate.graph.adapters import REGISTRY
from vetgate.graph.query import Q
from vetgate.graph.store import Graph

PROGRAM = """using Shop.Services;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IOrderService, OrderService>();
builder.Services.AddSingleton<PriceCache>();
builder.Services.AddTransient<Shop.Services.IClock, Shop.Services.SystemClock>();
builder.Services.AddScoped<IPaymentGateway>(sp => new StripeGateway(sp.GetRequiredService<IClock>()));
builder.Services.AddSingleton<IGeoService>(sp =>
{
    var o = sp.GetRequiredService<GeoOptions>();
    return o.Enabled ? ActivatorUtilities.CreateInstance<HttpGeoService>(sp) : new NoGeoService();
});
builder.Services.AddScoped<IReportReader>(sp => sp.GetRequiredService<ReportService>());
builder.Services.AddSingleton(new MailSettings { Host = "smtp" });
builder.Services.AddSingleton(typeof(IRepository<>), typeof(EfRepository<>));
builder.Services.AddSingleton<IConnection>(connection);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHostedService<CleanupWorker>();
builder.Services.AddDbContext<ShopDb>(o => o.UseNpgsql("x"));
builder.Services.AddHttpClient<ICatalogClient, CatalogClient>(c => c.Timeout = TimeSpan.FromSeconds(5));
builder.Services.AddHttpClient("named", c => { });
builder.Services.AddKeyedSingleton<INotifier, SmsNotifier>("sms");
builder.Services.TryAddScoped<IAuditSink, DbAuditSink>();
builder.Services.AddAuthorization(o => o.AddPolicy("admin", p => p.RequireRole("admin")));
builder.Services.AddShopModule();
var app = builder.Build();
app.MapGet("/health/ready", (Delegate)Ready);
app.MapPost(@"/v1/files/{name:regex(^\\w+$)}", Upload);
app.MapMethods("/v1/orders/{id}", ["PATCH"], PatchOrder);
app.MapMethods("/v1/orders/{id}/state", new[] { "PUT", "PATCH" }, PatchOrder);
app.MapHealthChecks("/healthz");
app.MapHub<ChatHub>("/hubs/chat");
app.MapGroup("/v2/items").MapGet("/{id}", GetItem);
var api = app.MapGroup("/api");
var v1 = api.MapGroup("/v1");
v1.MapDelete("/carts/{id}", DeleteCart);
app.MapOrderEndpoints();
app.Run();
static IResult Ready() => Results.Ok();
static IResult Upload(string name) => Results.Ok();
static IResult PatchOrder(int id) => Results.Ok();
static IResult GetItem(int id) => Results.Ok();
static IResult DeleteCart(int id) => Results.Ok();
"""
MODULE = """namespace Shop.Services;
public static class ShopModule {
    public static IServiceCollection AddShopModule(this IServiceCollection services) {
        services.AddScoped<IInventory, Inventory>();
        return services;
    }
}
"""
TYPES = """namespace Shop.Services;
public interface IOrderService { void Place(); }
public class OrderService : IOrderService { public void Place() { } }
public class PriceCache { }
public interface IClock { }
public class SystemClock : IClock { }
public interface IPaymentGateway { }
public class StripeGateway : IPaymentGateway { public StripeGateway(IClock c) { } }
public interface IGeoService { }
public class HttpGeoService : IGeoService { }
public class NoGeoService : IGeoService { }
public interface IInventory { }
public class Inventory : IInventory { }
public class ChatHub { }
"""
ENDPOINTS = """namespace Shop.Web;
public static class OrderEndpoints {
    public static IEndpointRouteBuilder MapOrderEndpoints(this IEndpointRouteBuilder app) {
        var g = app.MapGroup("/v3/orders").RequireAuthorization();
        g.MapGet("/", List);
        return app;
    }
    static IResult List() => Results.Ok();
}
"""


@pytest.fixture
def g(tmp_path):
    for p, t in {"src/Program.cs": PROGRAM, "src/ShopModule.cs": MODULE, "src/Types.cs": TYPES, "src/OrderEndpoints.cs": ENDPOINTS}.items():
        f = tmp_path / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t, encoding="utf-8")
    gr = Graph(tmp_path)
    gr.update()
    yield gr
    gr.close()


class A:
    def __init__(self, **kw):
        self.__dict__.update(dict(cmd="where", style="a", max_tokens=4000, all=False, depth=1, edges=False, format="text", ctx=0), **kw)


def regs():
    F = extract(REGISTRY["csharp"], (PROGRAM + MODULE).encode(), "Program.cs")
    return {(d["svc"], d["impl"], d["life"]) for d in F.di}


def test_di_shapes_are_read():
    r = regs()
    assert ("IOrderService", "OrderService", "Scoped") in r
    assert ("PriceCache", "PriceCache", "Singleton") in r
    assert ("IClock", "SystemClock", "Transient") in r                       # namespace-qualified
    assert ("IPaymentGateway", "StripeGateway", "Scoped") in r               # factory: what the lambda returns, not its arguments
    assert ("IGeoService", "HttpGeoService", "Singleton") in r and ("IGeoService", "NoGeoService", "Singleton") in r   # block body, both branches
    assert ("IReportReader", "ReportService", "Scoped") in r                 # forwarding registration
    assert ("MailSettings", "MailSettings", "Singleton") in r                # instance
    assert ("IRepository", "EfRepository", "Singleton") in r                 # typeof pair, open generic
    assert ("IConnection", None, "Singleton") in r                           # instance the graph cannot type
    assert ("CleanupWorker", "CleanupWorker", "Hosted") in r
    assert ("ShopDb", "ShopDb", "DbContext") in r
    assert ("ICatalogClient", "CatalogClient", "HttpClient") in r
    assert ("INotifier", "SmsNotifier", "Singleton") in r                    # keyed
    assert ("IAuditSink", "DbAuditSink", "Scoped") in r                      # TryAdd
    assert ("IInventory", "Inventory", "Scoped") in r                        # inside an IServiceCollection extension
    assert ("StripeGateway", "StripeGateway", "Scoped") not in r
    assert not {s for s, _, _ in r} & {"TimeProvider", "System", "named", "admin", "AddPolicy", "IClock2"}
    assert len(r) == 16


def test_where_shows_registration_and_implementation(g):
    out = run_query(g, A(target="IOrderService"))
    assert "src/Types.cs:2-2 iface IOrderService" in out
    assert "src/Program.cs:3-3 di Scoped IOrderService -> src/Types.cs:OrderService" in out
    out = run_query(g, A(target="OrderService"))                             # the implementation finds its registration too
    assert "src/Program.cs:3-3 di Scoped IOrderService" in out


def test_where_lists_every_implementation_and_extension_module(g):
    out = run_query(g, A(target="IGeoService"))
    assert "src/Program.cs:7-7 di Singleton IGeoService -> src/Types.cs:HttpGeoService" in out
    assert "src/Program.cs:7-7 di Singleton IGeoService -> src/Types.cs:NoGeoService" in out
    out = run_query(g, A(target="IInventory"))
    assert "src/ShopModule.cs:4-4 di Scoped IInventory in AddShopModule -> src/Types.cs:Inventory" in out


def test_where_framework_type_without_definition(g):
    out = run_query(g, A(target="IConnection"))
    assert out.strip() == "src/Program.cs:15-15 di Singleton IConnection (instance)"
    assert run_query(g, A(target="ShopDb")).strip() == "src/Program.cs:18-18 di DbContext ShopDb"


def test_minimal_api_route_forms(g):
    names = {r["route"]["name"]: r for r in Q(g).route("/")}
    assert names["GET /health/ready"]["handler"]["name"] == "Ready"              # (Delegate)Handler
    assert names["POST /v1/files/{name:regex(^\\w+$)}"]["handler"]["name"] == "Upload"   # verbatim path
    assert names["PATCH /v1/orders/{id}"]["handler"]["name"] == "PatchOrder"     # MapMethods, one verb
    assert names["ANY /v1/orders/{id}/state"]["handler"]["name"] == "PatchOrder"  # several verbs
    assert "ANY /healthz" in names
    assert names["ANY /hubs/chat"]["handler"]["name"] == "ChatHub"
    assert names["GET /v2/items/{id}"]["handler"]["name"] == "GetItem"           # inline MapGroup
    assert names["DELETE /api/v1/carts/{id}"]["handler"]["name"] == "DeleteCart" # nested group variables
    assert names["GET /v3/orders"]["handler"]["name"] == "List"                  # group in an endpoint extension
    out = run_query(g, A(cmd="route", target="/v1/orders/{id}"))
    assert "src/Program.cs:28-28 route PATCH /v1/orders/{id} => src/Program.cs:PatchOrder" in out


def test_incremental_update_replaces_registrations(g):
    p = Path(g.root) / "src/ShopModule.cs"
    p.write_text(MODULE.replace("AddScoped<IInventory, Inventory>", "AddSingleton<IInventory, Inventory>"), encoding="utf-8")
    g.update(["src/ShopModule.cs"])
    rows = g.db.execute("SELECT life FROM x_di WHERE svc='IInventory'").fetchall()
    assert rows == [("Singleton",)]


def test_schema_7_database_is_refused_on_query_and_rebuilt_on_build(tmp_path, capsys):
    """Schema 7 -> 8 (x_di): a graph.db from before is not read as if empty; `graph build` starts it over."""
    import sqlite3
    from vetgate.graph import cli as C
    from vetgate.graph.store import SCHEMA_VERSION
    (tmp_path / "Program.cs").write_text("var b = WebApplication.CreateBuilder(args);\nb.Services.AddScoped<IFoo, Foo>();\n", encoding="utf-8")
    db = tmp_path / ".vetgate" / "graph.db"
    db.parent.mkdir()
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO meta VALUES('schema','7')")
    c.execute("CREATE TABLE refs(id INTEGER, name_id INTEGER)")
    c.commit(); c.close()
    with pytest.raises(RuntimeError, match="format 7.*graph build"):
        Graph(tmp_path, create=False)
    assert C.main(["where", "IFoo", "--root", str(tmp_path)]) == 2
    assert "graph build" in capsys.readouterr().err
    assert C.main(["build", str(tmp_path)]) == 0
    assert "rebuilding" in capsys.readouterr().err
    g = Graph(tmp_path, create=False)
    try:
        assert g.db.execute("SELECT v FROM meta WHERE k='schema'").fetchone()[0] == SCHEMA_VERSION
        assert g.db.execute("SELECT COUNT(*) FROM x_di WHERE svc='IFoo'").fetchone()[0] == 1
    finally:
        g.close()


def test_update_of_some_files_on_an_old_database_rebuilds_everything(tmp_path):
    import sqlite3
    from vetgate.graph import cli as C
    (tmp_path / "A.cs").write_text("class A { int a() { return 1; } }\n", encoding="utf-8")
    (tmp_path / "B.cs").write_text("class B { int b() { return 2; } }\n", encoding="utf-8")
    db = tmp_path / ".vetgate" / "graph.db"
    db.parent.mkdir()
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO meta VALUES('schema','7')")
    c.commit(); c.close()
    assert C.main(["update", str(tmp_path), "A.cs"]) == 0
    g = Graph(tmp_path, create=False)
    try:
        assert g.stats()["files"] == 2
    finally:
        g.close()
