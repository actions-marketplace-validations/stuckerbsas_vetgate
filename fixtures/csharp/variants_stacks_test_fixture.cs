// FIXTURE-RULES: SQL_INJ, CMD_INJ, PATH_TRAVERSAL, SSRF, LDAP_INJ, XPATH_INJ, NOSQL_INJ, XSS_RAW_HTML, CODE_INJECTION, REGEX_INJECTION
using System;
using System.Data;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.ServiceModel;
using System.Text;
using System.Threading.Tasks;
using System.Xml;
using Amazon.Lambda.APIGatewayEvents;
using Amazon.Lambda.SQSEvents;
using Dapper;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Azure.WebJobs;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.EntityFrameworkCore;
using MongoDB.Bson;
using MongoDB.Driver;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;
using Azure.Messaging.ServiceBus;
using Confluent.Kafka;

namespace VetGate.Fixtures.Stacks;

// ---- Azure Functions, in-process and isolated; AWS Lambda
public class Functions
{
    [FunctionName("InProc")]
    public static void InProc([HttpTrigger(AuthorizationLevel.Anonymous, "get")] Microsoft.AspNetCore.Http.HttpRequest req)
    {
        Process.Start(req.Query["cmd"]); // EXPECT: CMD_INJ
    }

    [FunctionName("QueueIn")]
    public static void QueueIn([QueueTrigger("jobs")] string job) { Process.Start(job); } // EXPECT: CMD_INJ

    [Function("Isolated")]
    public static async Task Isolated([HttpTrigger(AuthorizationLevel.Anonymous, "post")] HttpRequestData req)
    {
        var body = await new StreamReader(req.Body).ReadToEndAsync();
        Process.Start(body); // EXPECT: CMD_INJ
    }

    [Function("IsolatedQuery")]
    public static void IsolatedQuery([HttpTrigger(AuthorizationLevel.Anonymous, "get")] HttpRequestData req)
    {
        var q = System.Web.HttpUtility.ParseQueryString(req.Url.Query);
        Process.Start(q["cmd"] ?? "ls"); // EXPECT: CMD_INJ
    }

    [Function("IsolatedSafe")]
    public static async Task IsolatedSafe([HttpTrigger(AuthorizationLevel.Anonymous, "post")] HttpRequestData req)
    {
        var body = await new StreamReader(req.Body).ReadToEndAsync();
        Process.Start("ls", body.Length.ToString());
    }

    public APIGatewayProxyResponse Lambda(APIGatewayProxyRequest request, Amazon.Lambda.Core.ILambdaContext ctx)
    {
        Process.Start(request.QueryStringParameters["c"]); // EXPECT: CMD_INJ
        return new APIGatewayProxyResponse();
    }

    public void LambdaQueue(SQSEvent evt, Amazon.Lambda.Core.ILambdaContext ctx)
    {
        foreach (var record in evt.Records) { Process.Start(record.Body); } // EXPECT: CMD_INJ
    }

    public void LambdaSafe(SQSEvent evt, Amazon.Lambda.Core.ILambdaContext ctx)
    {
        foreach (var record in evt.Records) { Process.Start("worker", record.MessageId.Length.ToString()); }
    }
}

// ---- brokers
public class Brokers
{
    public void Rabbit(IModel channel)
    {
        var consumer = new EventingBasicConsumer(channel);
        consumer.Received += (s, ea) => { Process.Start(Encoding.UTF8.GetString(ea.Body.ToArray())); }; // EXPECT: CMD_INJ
    }

    public async Task Bus(ServiceBusProcessor processor)
    {
        processor.ProcessMessageAsync += async args => { Process.Start(args.Message.Body.ToString()); await Task.CompletedTask; }; // EXPECT: CMD_INJ
    }

    public void KafkaLoop(IConsumer<string, string> consumer)
    {
        var result = consumer.Consume();
        Process.Start(result.Message.Value); // EXPECT: CMD_INJ
    }

    public void Local(IModel channel)
    {
        var timer = new System.Timers.Timer();
        timer.Elapsed += (s, e) => { Process.Start("cleanup"); };
    }
}

// ---- WCF / SignalR
[ServiceContract]
public interface IOps { [OperationContract] string Run(string cmd); [OperationContract] string Safe(string cmd); }
public class Ops : IOps
{
    public string Run(string cmd) { Process.Start(cmd); return ""; } // EXPECT: CMD_INJ
    public string Safe(string cmd) { Process.Start("ls"); return cmd.Length.ToString(); }
}

public class ChatHub : Hub
{
    public Task Send(string path) { return Task.FromResult(File.ReadAllText(path)); } // EXPECT: PATH_TRAVERSAL
    public Task SendSafe(string path) { return Task.FromResult(File.ReadAllText("/srv/fixed.txt") + path.Length); }
}

// ---- data access
public class Data : ControllerBase
{
    private readonly DbContext _db;
    public Data(DbContext db) { _db = db; }

    [HttpGet("ef")] public object Ef([FromQuery] string n) { return _db.Database.ExecuteSqlRaw("delete from t where n='" + n + "'"); } // EXPECT: SQL_INJ
    [HttpGet("ef2")] public object Ef2([FromQuery] string n) { return _db.Database.ExecuteSqlInterpolated($"delete from t where n={n}"); }
    [HttpGet("dp")] public object Dp([FromQuery] string n, IDbConnection c) { return c.Query<int>($"select 1 from t where n='{n}'"); } // EXPECT: SQL_INJ
    [HttpGet("dp2")] public object Dp2([FromQuery] string n, IDbConnection c) { return c.Query<int>("select 1 from t where n=@n", new { n }); }
    [HttpGet("ado")] public object Ado([FromQuery] string n, SqlConnection c) { var cmd = new SqlCommand("select 1 from t where n='" + n + "'", c); return cmd.ExecuteScalar(); } // EXPECT: SQL_INJ
    [HttpGet("ado2")] public object Ado2([FromQuery] string n, SqlConnection c) { var cmd = new SqlCommand("select 1 from t where n=@n", c); cmd.Parameters.AddWithValue("@n", n); return cmd.ExecuteScalar(); }
    [HttpGet("mg")] public object Mg([FromQuery] string json, IMongoCollection<BsonDocument> col) { return col.Find(BsonDocument.Parse(json)).ToList(); } // EXPECT: NOSQL_INJ
    [HttpGet("mg2")] public object Mg2([FromQuery] string v, IMongoCollection<BsonDocument> col) { return col.Find(Builders<BsonDocument>.Filter.Eq("n", v)).ToList(); }
    [HttpGet("ld")] public object Ld([FromQuery] string u) { var s = new DirectorySearcher(new DirectoryEntry("LDAP://x")); s.Filter = "(uid=" + u + ")"; return s.FindOne(); } // EXPECT: LDAP_INJ
    [HttpGet("ld2")] public object Ld2([FromQuery] string u) { var s = new DirectorySearcher(new DirectoryEntry("LDAP://x")); s.Filter = "(uid=fixed)"; return s.FindOne(); }
    [HttpGet("xp")] public object Xp([FromQuery] string u, XmlDocument d) { return d.SelectNodes("//user[@id='" + u + "']"); } // EXPECT: XPATH_INJ
    [HttpGet("xp2")] public object Xp2([FromQuery] string u, XmlDocument d) { return d.SelectNodes("//user[@id='1']"); }
}

// ---- outbound, regex, scripting, razor
public class Misc : ControllerBase
{
    private readonly HttpClient _http = new();
    [HttpGet("ss")] public async Task<object> Ss([FromQuery] string url) { return await _http.GetStringAsync(url); } // EXPECT: SSRF
    [HttpGet("ss2")] public async Task<object> Ss2([FromQuery] string id) { return await _http.GetStringAsync("https://api.example.test/items/" + Uri.EscapeDataString(id)); }
    [HttpGet("rx")] public object Rx([FromQuery] string p) { return new System.Text.RegularExpressions.Regex(p).IsMatch("abc"); } // EXPECT: REGEX_INJECTION
    [HttpGet("rx2")] public object Rx2([FromQuery] string p) { return new System.Text.RegularExpressions.Regex(System.Text.RegularExpressions.Regex.Escape(p)).IsMatch("abc"); }
    [HttpGet("rs")] public async Task<object> Rs([FromQuery] string code) { return await Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync(code); } // EXPECT: CODE_INJECTION
    [HttpGet("mk")] public object Mk([FromQuery] string html) { return new Microsoft.AspNetCore.Html.HtmlString(html); } // EXPECT: XSS_RAW_HTML
    [HttpGet("mk2")] public object Mk2([FromQuery] string html) { return new Microsoft.AspNetCore.Html.HtmlString(System.Net.WebUtility.HtmlEncode(html)); }
}

// ---- a filter object kept in a field, read by a helper that builds the statement
public sealed class SearchFilter { public string Owner { get; set; } = ""; public int Limit { get; set; } = 10; }
public class Search : ControllerBase
{
    private SearchFilter _filter = new();
    private readonly SqlConnection _conn = new();
    private void Keep(string owner) { _filter = new SearchFilter { Owner = owner.Trim() }; }
    private string Statement() { return "select id from t where owner='" + _filter.Owner + "'"; }
    [HttpGet("sf")] public object Sf([FromQuery] string owner) { Keep(owner); return new SqlCommand(Statement(), _conn).ExecuteScalar(); } // EXPECT: SQL_INJ
    private string StatementFixed() { return "select id from t where limit=" + _filter.Limit; }
    [HttpGet("sf2")] public object Sf2([FromQuery] string owner) { return new SqlCommand("select 1", _conn).ExecuteScalar(); }
}

public class Pages : ControllerBase
{
    [HttpGet("pg")] public HttpResponseMessage Pg([FromQuery] string who) { return new HttpResponseMessage { Content = new StringContent("<h1>" + who + "</h1>", Encoding.UTF8, "text/html") }; } // EXPECT: XSS_RAW_HTML
    [HttpGet("pg2")] public HttpResponseMessage Pg2([FromQuery] string who) { return new HttpResponseMessage { Content = new StringContent("<h1>" + System.Net.WebUtility.HtmlEncode(who) + "</h1>", Encoding.UTF8, "text/html") }; }
}
