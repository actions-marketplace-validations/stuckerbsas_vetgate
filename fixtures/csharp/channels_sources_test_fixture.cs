// FIXTURE-RULES: MASS_ASSIGNMENT_ROLE, SSRF, XSS_RAW_HTML, OPEN_REDIRECT, PATH_TRAVERSAL, LOG_SENSITIVE_DATA, JWT_VALIDATION_DISABLED, HARDCODED_SECRET, INSECURE_COOKIE, INSECURE_DESERIALIZATION
using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Web.UI;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Nancy;
using Nancy.ModelBinding;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;
using ServiceStack;

namespace VetGate.Fixtures.Channels;

// ---- sources by registration / base class / parameter type, not by name -------------------------------------------

public class Profile { public string Nick { get; set; } public string Tier { get; set; } public bool Locked { get; set; } }

public static class ProfileEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapPut("/p/{id}", Overwrite);
        app.MapPatch("/q/{id}", Merge);
    }

    // a method group registered as a minimal-API handler: the Profile parameter is bound from the request body
    private static void Overwrite(int id, Profile incoming, Profile stored)
    {
        foreach (var prop in typeof(Profile).GetProperties())
        {
            var v = prop.GetValue(incoming);
            if (v is not null) { prop.SetValue(stored, v); } // EXPECT: MASS_ASSIGNMENT_ROLE
        }
    }

    private static void Merge(int id, Profile incoming, Profile stored)
    {
        stored.Nick = incoming.Nick;
    }
}

public class PreviewModule : NancyModule
{
    public PreviewModule()
    {
        Post("/go", async (args, ct) =>
        {
            var req = this.Bind<Target>();
            var c = new HttpClient { BaseAddress = new Uri(req.Site) }; // EXPECT: SSRF
            return await c.GetStringAsync("/");
        });
        Post("/fixed", async (args, ct) =>
        {
            var req = this.Bind<Target>();
            var c = new HttpClient { BaseAddress = new Uri("https://api.example.test/") };
            return await c.GetStringAsync(req.Site.Length.ToString());
        });
    }
}

public class Target { public string Site { get; set; } }

public class GetCard : IReturn<string> { public string Title { get; set; } }

public class CardService : Service
{
    public object Get(GetCard request)
    {
        var html = "<h1>" + request.Title + "</h1>";
        return new HttpResult(html, "text/html"); // EXPECT: XSS_RAW_HTML
    }

    public object Any(GetCard request)
    {
        var html = "<h1>" + WebUtility.HtmlEncode(request.Title) + "</h1>";
        return new HttpResult(html, "text/html");
    }
}

public sealed class RawListener
{
    private string _label = "guest";

    public async System.Threading.Tasks.Task Respond(HttpListenerContext context)
    {
        var raw = context.Request.Cookies["label"];
        if (raw != null) { _label = WebUtility.UrlDecode(raw.Value); }
        var page = new StringBuilder();
        page.Append("<p>Hello ");
        page.Append(_label);
        var bytes = Encoding.UTF8.GetBytes(page.ToString());
        context.Response.ContentType = "text/html";
        await context.Response.OutputStream.WriteAsync(bytes, 0, bytes.Length); // EXPECT: XSS_RAW_HTML
    }

    public async System.Threading.Tasks.Task RespondEncoded(HttpListenerContext context)
    {
        var raw = context.Request.Cookies["label"];
        var page = new StringBuilder();
        page.Append("<p>Hello ");
        page.Append(WebUtility.HtmlEncode(raw.Value));
        var bytes = Encoding.UTF8.GetBytes(page.ToString());
        context.Response.ContentType = "text/html";
        await context.Response.OutputStream.WriteAsync(bytes, 0, bytes.Length);
    }
}

public partial class NextPage : Page
{
    private string _dest;

    protected void Page_Load(object sender, EventArgs e) { _dest = RouteData.Values["to"] as string; }

    protected void Go_Click(object sender, EventArgs e)
    {
        Response.Redirect(_dest); // EXPECT: OPEN_REDIRECT
    }

    protected void GoLocal_Click(object sender, EventArgs e)
    {
        var d = RouteData.Values["to"] as string;
        if (new System.Web.Mvc.UrlHelper(null).IsLocalUrl(d)) { Response.Redirect(d); }
    }
}

public class UploadHandler : System.Web.Http.ApiController
{
    private static readonly string Root = "/data";

    private static string NameOf(HttpContent part) => part.Headers.ContentDisposition.FileName.Trim('"');

    public void Save(HttpContent part)
    {
        var p = Path.Combine(Root, NameOf(part));
        File.Create(p); // EXPECT: PATH_TRAVERSAL
    }

    public void SaveSafe(HttpContent part)
    {
        var p = Path.Combine(Root, Path.GetFileName(NameOf(part)));
        File.Create(p);
    }
}

public sealed class TriggerFunction
{
    private readonly ILogger<TriggerFunction> _log;

    public void Run(Microsoft.Azure.Functions.Worker.Http.HttpRequestData request)
    {
        var all = new Dictionary<string, string>();
        foreach (var h in request.Headers) { all[h.Key] = string.Join(",", h.Value); }
        _log.LogInformation("seen {@All}", all); // EXPECT: LOG_SENSITIVE_DATA
    }

    public void RunQuiet(Microsoft.Azure.Functions.Worker.Http.HttpRequestData request)
    {
        _log.LogInformation("method {Method}", request.Method);
    }
}

public class TokenReader : System.Net.Http.DelegatingHandler
{
    private readonly JwtSecurityTokenHandler _h = new JwtSecurityTokenHandler();

    private ClaimsPrincipal Build(HttpRequestMessage request)
    {
        var raw = request.Headers.Authorization.Parameter;
        var jwt = _h.ReadJwtToken(raw); // EXPECT: JWT_VALIDATION_DISABLED
        return new ClaimsPrincipal(new ClaimsIdentity(jwt.Claims, "Bearer"));
    }
}

// ---- credentials assembled from constants ------------------------------------------------------------------------

public static class DbDefaults
{
    private const string Head = "winter";
    private const string Tail = "2024!";
    public static string Password() => string.Concat(Head, "-", Tail);
}

public sealed class Warehouse
{
    private static SqlConnectionStringBuilder Build(string pw) =>
        new SqlConnectionStringBuilder { DataSource = "db", UserID = "svc", Password = pw }; // EXPECT: HARDCODED_SECRET

    public SqlConnection Open(string pw = null) => new SqlConnection(Build(pw ?? DbDefaults.Password()).ConnectionString);

    private static SqlConnectionStringBuilder BuildFromConfig(string fromConfig) =>
        new SqlConnectionStringBuilder { DataSource = "db", UserID = "svc", Password = fromConfig };

    public SqlConnection OpenConfigured(string fromConfig) => new SqlConnection(BuildFromConfig(fromConfig).ConnectionString);
}

// ---- positive proofs from a helper's own body --------------------------------------------------------------------

public static class CookieFactory
{
    public static CookieOptions Make()
    {
        var o = new CookieOptions { Secure = false, HttpOnly = false };
        o.Secure = true;
        o.HttpOnly = true;
        return o;
    }
}

public sealed class KnownTypesBinder : ISerializationBinder
{
    private static readonly Dictionary<string, Type> Known = new() { ["a"] = typeof(Profile) };

    public Type BindToType(string assemblyName, string typeName) => Known.TryGetValue(typeName, out var t) ? t : throw new JsonSerializationException(typeName);

    public void BindToName(Type serializedType, out string assemblyName, out string typeName) { assemblyName = null; typeName = "a"; }
}

public sealed class AnyTypeBinder : ISerializationBinder
{
    public Type BindToType(string assemblyName, string typeName) => Type.GetType(typeName + ", " + assemblyName);

    public void BindToName(Type serializedType, out string assemblyName, out string typeName) { assemblyName = null; typeName = serializedType.Name; }
}

public sealed class Reader
{
    private readonly JsonSerializerSettings _tight = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };
    private readonly JsonSerializerSettings _loose = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto }; // EXPECT: INSECURE_DESERIALIZATION

    public Reader()
    {
        _tight.SerializationBinder = new KnownTypesBinder();
        _loose.SerializationBinder = new AnyTypeBinder();
    }
}
