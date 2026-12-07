// FIXTURE-RULES: SQL_INJ, CMD_INJ, PATH_TRAVERSAL, OPEN_REDIRECT, XSS_RAW_HTML, INSECURE_DESERIALIZATION, JWT_VALIDATION_DISABLED, XXE, LOG_SENSITIVE_DATA, SSRF
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using System.Web;
using System.Web.Http;
using System.Web.UI;
using System.Xml;
using Grpc.Core;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using NHibernate;

namespace VetGate.Fixtures.Stacks2;

// ---- gRPC
public class Greeter : Greeter.GreeterBase
{
    public override Task<Reply> Run(Req request, ServerCallContext context) { Process.Start(request.Cmd); return Task.FromResult(new Reply()); } // EXPECT: CMD_INJ
    public override Task<Reply> RunSafe(Req request, ServerCallContext context) { Process.Start("ls"); return Task.FromResult(new Reply()); }
}

// ---- Blazor
public partial class Viewer : ComponentBase
{
    [Parameter] public string Html { get; set; } = "";
    [SupplyParameterFromQuery] public string Name { get; set; } = "";
    public MarkupString Raw() => (MarkupString)Name; // EXPECT: XSS_RAW_HTML
    public MarkupString Plain() => (MarkupString)"<b>fixed</b>";
    public MarkupString Encoded() => (MarkupString)HttpUtility.HtmlEncode(Name);
}

// ---- Web API 2
public class FilesApiController : ApiController
{
    [HttpGet] public string Get(string name) { return File.ReadAllText(name); } // EXPECT: PATH_TRAVERSAL
    [HttpGet] public string Safe(string name) { return File.ReadAllText(Path.Combine("/srv", Path.GetFileName(name))); }
    [HttpPost] public IHttpActionResult Go(string next) { return Redirect(next); } // EXPECT: OPEN_REDIRECT
}

// ---- WebForms
public partial class Landing : Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        var target = Request.QueryString["next"];
        Response.Redirect(target); // EXPECT: OPEN_REDIRECT
        var who = Request.QueryString["who"];
        Response.Write("<p>" + who + "</p>"); // EXPECT: XSS_RAW_HTML
        Response.Write("<p>" + Server.HtmlEncode(who) + "</p>");
    }
}

// ---- console worker
public class Worker : BackgroundService
{
    protected override Task ExecuteAsync(System.Threading.CancellationToken stoppingToken)
    {
        var args = Environment.GetCommandLineArgs();
        Process.Start(args[0]);
        Process.Start("ls");
        return Task.CompletedTask;
    }
}

// ---- NHibernate and ADO.NET
public class Repo : ControllerBase
{
    private readonly ISession _s;
    public Repo(ISession s) { _s = s; }
    [HttpGet("nh")] public object Nh([FromQuery] string n) { return _s.CreateSQLQuery("select * from t where n='" + n + "'").List(); } // EXPECT: SQL_INJ
    [HttpGet("nh2")] public object Nh2([FromQuery] string n) { return _s.CreateSQLQuery("select * from t where n=:n").SetParameter("n", n).List(); }
}

// ---- serializers
public class Serde : ControllerBase
{
    [HttpPost("bf")] public object Bf([FromBody] string body) { var f = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter(); return f.Deserialize(new MemoryStream(Convert.FromBase64String(body))); } // EXPECT: INSECURE_DESERIALIZATION
    [HttpPost("nj")] public object Nj([FromBody] string body) { return JsonConvert.DeserializeObject(body, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }); } // EXPECT: INSECURE_DESERIALIZATION
    [HttpPost("nj2")] public object Nj2([FromBody] string body) { return JsonConvert.DeserializeObject<Dto>(body); }
}
public class Dto { public string A { get; set; } = ""; }

// ---- JWT, XML
public class Setup
{
    public static TokenValidationParameters Bad() => new TokenValidationParameters { ValidateIssuerSigningKey = false, ValidateLifetime = false }; // EXPECT: JWT_VALIDATION_DISABLED
    public static TokenValidationParameters Good() => new TokenValidationParameters { ValidateIssuerSigningKey = true, ValidateLifetime = true };
    public static XmlDocument LoadBad(string xml) { var d = new XmlDocument { XmlResolver = new XmlUrlResolver() }; d.LoadXml(xml); return d; } // EXPECT: XXE
    public static XmlDocument LoadGood(string xml) { var d = new XmlDocument { XmlResolver = null }; d.LoadXml(xml); return d; }
}
