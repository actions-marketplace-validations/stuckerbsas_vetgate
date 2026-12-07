// FIXTURE-RULES: OPEN_REDIRECT, XSS_RAW_HTML, XPATH_INJ, LDAP_INJ, CODE_INJECTION, HARDCODED_SECRET, INSECURE_RANDOM, LOG_SENSITIVE_DATA
using System;
using System.CodeDom.Compiler;
using System.DirectoryServices;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using System.Web.Mvc;
using System.Web.Security;
using System.Web.UI.WebControls;
using System.Xml.XPath;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

// ---- OPEN_REDIRECT: Server.Transfer and RedirectToPage (low) -------------------------------------------------
public class TransferHandler : IHttpHandler
{
    public void ProcessRequest(HttpContext ctx)
    {
        string page = ctx.Request.QueryString["page"];
        ctx.Server.Transfer(page); // EXPECT: OPEN_REDIRECT
        ctx.Server.Transfer("~/Home.aspx");
        string checkedPage = ctx.Request.QueryString["next"];
        if (checkedPage.StartsWith("/pages/"))
        {
            ctx.Server.Transfer(checkedPage);
        }
    }

    public bool IsReusable => true;
}

public class PageRedirectController : ControllerBase
{
    [HttpPost]
    public IActionResult Go([FromBody] string value)
    {
        return RedirectToPage(value); // EXPECT: OPEN_REDIRECT
    }

    [HttpPost("fixed")]
    public IActionResult GoFixed([FromBody] string value)
    {
        return RedirectToPage("/Index");
    }
}

// ---- XSS_RAW_HTML --------------------------------------------------------------------------------------------
public class HelperAndControls
{
    Label statusLabel;
    Literal body;
    Table table;
    TextBox nameBox;

    public void Raw(HttpContextBase context, HtmlHelper html)
    {
        string name = context.Request.QueryString["name"];
        html.Raw(name); // EXPECT: XSS_RAW_HTML
        html.Raw(HttpUtility.HtmlEncode(name));
    }

    public void Controls(HttpContext context)
    {
        string name = context.Request.QueryString["name"];
        statusLabel.Text = name; // EXPECT: XSS_RAW_HTML
        body.Text = name; // EXPECT: XSS_RAW_HTML
        table.Caption = name; // EXPECT: XSS_RAW_HTML
        statusLabel.Text = HttpUtility.HtmlEncode(name);
        nameBox.Text = name; // TextBox.Text is encoded when rendered
    }

    public void ControlsThroughBuilder(HttpContext context)
    {
        var sb = new StringBuilder();
        sb.AppendFormat("{0} says hi", context.Request.QueryString["who"]);
        statusLabel.Text = sb.ToString(); // EXPECT: XSS_RAW_HTML
    }

    public void Content(HttpContextBase context)
    {
        string name = context.Request.QueryString["name"];
        var content = new StringContent(name); // EXPECT: XSS_RAW_HTML
        var json = new StringContent(name, Encoding.UTF8, "application/json");
        var safe = new StringContent(HttpUtility.HtmlEncode(name));
    }

    public async System.Threading.Tasks.Task Outbound(HttpClient client, HttpContextBase context)
    {
        string name = context.Request.QueryString["name"];
        await client.PostAsync("https://backend.example/api", new StringContent(name));
    }

    public void ContentType(HttpContextBase context)
    {
        var ct = context.Request.ContentType;
        var v = new HtmlString(ct); // EXPECT: XSS_RAW_HTML
        bool isJson = context.Request.ContentType == "application/json";
    }
}

public class RazorGenerated : System.Web.Mvc.WebViewPage<dynamic>
{
    public override void Execute()
    {
        var sayHi = Request.QueryString["sayHi"];
        WriteLiteral("<b>static</b>");
        WriteLiteral(sayHi); // EXPECT: XSS_RAW_HTML
        WriteLiteral(HttpUtility.HtmlEncode(sayHi));
        WriteLiteralTo(Output, sayHi); // EXPECT: XSS_RAW_HTML
        BeginWriteTagHelperAttribute();
        WriteLiteral(sayHi);
        var attr = EndWriteTagHelperAttribute();
        WriteLiteral(sayHi); // EXPECT: XSS_RAW_HTML
    }
}

public class RawUrlHtmlString : IHtmlString
{
    private HttpRequestBase Request { get; set; }

    public string ToHtmlString()
    {
        return Request.RawUrl; // EXPECT: XSS_RAW_HTML
    }
}

public class FixedHtmlString : IHtmlString
{
    public string ToHtmlString()
    {
        return "<b>fixed</b>";
    }
}

// ---- XPATH_INJ: XPathNavigator.Matches ---------------------------------------------------------------------
public class NavigatorMatches : IHttpHandler
{
    public void ProcessRequest(HttpContext ctx)
    {
        string user = ctx.Request.QueryString["user"];
        var path = "//users/user[login/text()='" + user + "']";
        var nav = new XPathDocument("users.xml").CreateNavigator();
        nav.Matches(path); // EXPECT: XPATH_INJ
        nav.Matches(XPathExpression.Compile("//users/user"));
        var rx = new System.Text.RegularExpressions.Regex("a");
        rx.Matches(user);
    }

    public bool IsReusable => true;
}

// ---- LDAP_INJ: DirectoryEntry path --------------------------------------------------------------------------
public class DirectoryPath : IHttpHandler
{
    public void ProcessRequest(HttpContext ctx)
    {
        string user = ctx.Request.QueryString["user"];
        var entry = new DirectoryEntry();
        entry.Path = "LDAP://CN=" + user; // EXPECT: LDAP_INJ
        var entry2 = new DirectoryEntry("LDAP://CN=" + user); // EXPECT: LDAP_INJ
        var entry3 = new DirectoryEntry("LDAP://CN=Users,DC=example,DC=com");
    }

    public bool IsReusable => true;
}

// ---- CODE_INJECTION: CodeDom compiler ----------------------------------------------------------------------
public class CodeDomCompile : IHttpHandler
{
    public void ProcessRequest(HttpContext ctx)
    {
        string code = ctx.Request.QueryString["code"];
        var provider = new Microsoft.CSharp.CSharpCodeProvider();
        var cp = new CompilerParameters();
        provider.CompileAssemblyFromSource(cp, code); // EXPECT: CODE_INJECTION
        provider.CompileAssemblyFromSource(cp, "class A { }");
    }

    public bool IsReusable => true;
}

// ---- HARDCODED_SECRET (low): key bytes through locals and helpers; MembershipUser name -----------------------
public static class KeyFlows
{
    public static void Alias()
    {
        var aes = new AesCryptoServiceProvider();
        var raw = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        var key = raw;
        aes.Key = key; // EXPECT: HARDCODED_SECRET
        aes.Key = System.IO.File.ReadAllBytes("secret.key");
    }

    public static byte[] Encrypt(byte[] plain, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        var enc = aes.CreateEncryptor(key, iv); // EXPECT: HARDCODED_SECRET
        return enc.TransformFinalBlock(plain, 0, plain.Length);
    }

    public static byte[] EncryptDerived(byte[] plain, byte[] password, byte[] iv)
    {
        using var aes = Aes.Create();
        using var kdf = new Rfc2898DeriveBytes(password, new byte[16], 100);
        var enc = aes.CreateEncryptor(kdf.GetBytes(16), iv);
        return enc.TransformFinalBlock(plain, 0, plain.Length);
    }

    public static void Run(byte[] plain, byte[] iv)
    {
        var fixedKey = new byte[] { 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9 };
        Encrypt(plain, fixedKey, iv);
        EncryptDerived(plain, fixedKey, iv);
    }

    public static void Provision(string password)
    {
        var user = new MembershipUser(providerName: "provider", name: "admin", providerUserKey: 1); // EXPECT: HARDCODED_SECRET
        var other = new MembershipUser(providerName: "provider", name: password, providerUserKey: 1);
        var mockUser = new MembershipUser(providerName: "provider", name: "fake-user", providerUserKey: 1);
    }
}

// ---- INSECURE_RANDOM (low): Membership.GeneratePassword ------------------------------------------------------
public static class PasswordGen
{
    public static string Biased()
    {
        return Membership.GeneratePassword(12, 3); // EXPECT: INSECURE_RANDOM
    }
}

// ---- LOG_SENSITIVE_DATA: getter calls, password text boxes, personal data (low) ------------------------------
public class LogCases
{
    private Microsoft.Extensions.Logging.ILogger _log;
    private TextBox pw, plain;
    private Person person;

    private string GetPassword() => "x";
    private string GetPasswordHash() => "x";
    private string GetPasswordPolicy() => "x";
    private static string Mask(string s) => "***";

    public void Log()
    {
        pw.PasswordChar = '*';
        _log.LogWarning(GetPassword()); // EXPECT: LOG_SENSITIVE_DATA
        _log.LogWarning(pw.Text); // EXPECT: LOG_SENSITIVE_DATA
        _log.LogInformation(person.GetTelephone()); // EXPECT: LOG_SENSITIVE_DATA
        _log.LogWarning(GetPasswordHash());
        _log.LogWarning(GetPasswordPolicy());
        _log.LogWarning(Mask(GetPassword()));
        _log.LogWarning(plain.Text);
    }
}

public class Person
{
    public string GetTelephone() => "";
}
