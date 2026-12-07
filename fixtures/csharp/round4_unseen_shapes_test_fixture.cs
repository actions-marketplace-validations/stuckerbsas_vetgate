// FIXTURE-RULES: CMD_INJ, SQL_INJ, OPEN_REDIRECT, NOSQL_INJ, HARDCODED_SECRET, CERT_VALIDATION_DISABLED
using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;
using MongoDB.Bson;
using MongoDB.Driver;
using Npgsql;

namespace VetGate.Fixtures.Round4;

public interface IJobQueue { Task<Job> DequeueAsync(CancellationToken ct); }
public class Job { public string Text { get; set; } }

// Source: an in-file queue abstraction pulled inside a hosted worker loop.
public class Worker : BackgroundService
{
    private readonly IJobQueue _queue;
    public Worker(IJobQueue q) { _queue = q; }
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var job = await _queue.DequeueAsync(ct);
            Process.Start("tool", "--in " + job.Text); // EXPECT: CMD_INJ
        }
    }
}

// SQL text built in minimal-API lambdas / top-level style handlers.
public static class Endpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/c", (string sort, IDbConnection db) =>
        {
            var sql = "SELECT * FROM t ORDER BY " + sort;
            return db.Query<int>(sql); // EXPECT: SQL_INJ
        });
        app.MapGet("/d", (string sort, IDbConnection db) =>
        {
            var key = sort;
            if (string.IsNullOrEmpty(key)) { key = "id"; }
            return db.Query<int>("SELECT * FROM t ORDER BY " + key); // EXPECT: SQL_INJ
        });
        app.MapGet("/e", (int n, IDbConnection db) =>
        {
            return db.Query<int>("SELECT * FROM t WHERE id = @n", new { n });
        });
    }
}

// A default applied on one path only does not clean the other path; a check that restricts the value does.
public class Redirects : Controller
{
    [HttpPost("a")] public IActionResult A([FromForm] string next) { var d = next; if (string.IsNullOrEmpty(d)) { d = "/home"; } return Redirect(d.Trim()); } // EXPECT: OPEN_REDIRECT
    [HttpPost("b")] public IActionResult B([FromForm] string next) { var d = next; if (!Url.IsLocalUrl(d)) { d = "/home"; } return Redirect(d); }
    [HttpPost("c")] public IActionResult C([FromForm] string next) { var d = next; if (string.IsNullOrEmpty(d) || !Url.IsLocalUrl(d)) { d = "/home"; } return Redirect(d); }
}

// A public service method taking caller data and building JSON filter text from it.
public sealed class Criteria { public string Name { get; set; } }
public sealed class Lookup
{
    private readonly IMongoCollection<BsonDocument> _c;
    public Lookup(IMongoCollection<BsonDocument> c) { _c = c; }
    public void Find(Criteria crit)
    {
        var parts = new List<string>();
        parts.Add("name: '" + crit.Name + "'");
        var filter = BsonDocument.Parse("{ " + string.Join(", ", parts) + " }");
        _c.Find(filter); // EXPECT: NOSQL_INJ
    }
    public void FindFixed(Criteria crit)
    {
        var filter = new BsonDocument("name", crit.Name);
        _c.Find(filter);
    }
}

// A literal default on a settings property read through a typed field.
public sealed class Settings
{
    public string Host { get; init; } = "db.example.test";
    public string Secret { get; init; } = Fallback;
    private const string Fallback = "change-me-locally";
}
public sealed class Store
{
    private readonly Settings _s;
    public Store(Settings s) { _s = s; }
    public string Conn()
    {
        var b = new NpgsqlConnectionStringBuilder { Host = _s.Host, Password = _s.Secret }; // EXPECT: HARDCODED_SECRET
        return b.ConnectionString;
    }
}
public sealed class BoundSettings
{
    public string Secret { get; set; }
}
public sealed class Binder
{
    public static void Bind(BoundSettings s, string fromConfig) { s.Secret = fromConfig; }
    public string Conn(BoundSettings s) => new NpgsqlConnectionStringBuilder { Host = "h", Password = s.Secret }.ConnectionString;
}

// An accept-all callback assigned in the default arm of a switch.
public sealed class Client
{
    public static void Tune(HttpClientHandler h, string mode)
    {
        h.ServerCertificateCustomValidationCallback = mode switch // EXPECT: CERT_VALIDATION_DISABLED
        {
            "strict" => null,
            _ => static (_, _, _, _) => true
        };
    }
    public static void TuneSafe(HttpClientHandler h, string mode)
    {
        h.ServerCertificateCustomValidationCallback = mode switch
        {
            "strict" => null,
            _ => static (_, _, _, e) => e == System.Net.Security.SslPolicyErrors.None
        };
    }
}

// TrustServerCertificate: installer / design-time code is low, runtime data access stays high.
public sealed class SchemaInstaller
{
    public string Cs() => new Microsoft.Data.SqlClient.SqlConnectionStringBuilder { DataSource = "x", TrustServerCertificate = true }.ConnectionString;  // EXPECT: CERT_VALIDATION_DISABLED (low)
}
public sealed class OrdersRepo
{
    public string Cs() => new Microsoft.Data.SqlClient.SqlConnectionStringBuilder { DataSource = "x", TrustServerCertificate = true }.ConnectionString; // EXPECT: CERT_VALIDATION_DISABLED
}

// Text passed through GetBytes keeps its taint; a hash / encoder applied after it clears.
public class BytesFlows : Controller
{
    [HttpGet("g1")] public void G1([FromQuery] string q) { var t = System.Text.Encoding.UTF8.GetString(System.Text.Encoding.UTF8.GetBytes(q)); Process.Start("tool", t); } // EXPECT: CMD_INJ
    [HttpGet("g2")] public void G2([FromQuery] string q) { var h = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(q))); Process.Start("tool", h); }
    [HttpGet("g3")] public void G3([FromQuery] string q) { var h = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(q)); Process.Start("tool", Uri.EscapeDataString(h)); }
}
