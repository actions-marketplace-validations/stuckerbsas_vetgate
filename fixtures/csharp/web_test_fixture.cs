// FIXTURE-RULES: SSRF, OPEN_REDIRECT, XSS_RAW_HTML, XXE, CERT_VALIDATION_DISABLED, JWT_VALIDATION_DISABLED, INSECURE_RANDOM, CORS_PERMISSIVE
using System;
using System.Net.Http;
using System.Security.Cryptography;
using System.Xml;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace VetGate.Fixtures;

[Authorize]
[ApiController]
[Route("api/web-test")]
public sealed class WebVariantsController : Controller
{
    private readonly HttpClient _http;
    private const string GraphBase = "https://graph.microsoft.com/v1.0";

    public WebVariantsController(HttpClient http) => _http = http;

    // ---------------- SSRF
    [HttpGet("vuln-ssrf")]
    public async Task<string> VulnSsrf([FromQuery] string url)
    {
        return await _http.GetStringAsync(url); // EXPECT: SSRF
    }

    [HttpPost("vuln-ssrf-interp")]
    public async Task<IActionResult> VulnSsrfInterp([FromQuery] string host)
    {
        var target = $"{host}/internal/status";
        var res = await _http.GetAsync(target); // EXPECT: SSRF
        return Ok(res.StatusCode);
    }

    [HttpGet("vuln-ssrf-message")]
    public async Task<IActionResult> VulnSsrfMessage([FromQuery] string webhook)
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, new Uri(webhook)); // EXPECT: SSRF
        return Ok((await _http.SendAsync(msg)).StatusCode);
    }

    [HttpGet("safe-ssrf-fixed-host")]
    public async Task<string> SafeFixedHost([FromQuery] string userId)
    {
        // Request data only in the path under a fixed origin: not SSRF.
        return await _http.GetStringAsync($"{GraphBase}/users/{Uri.EscapeDataString(userId)}");
    }

    [HttpGet("safe-ssrf-allowlist")]
    public async Task<string> SafeAllowlist([FromQuery] string url)
    {
        var uri = new Uri(url);
        if (!AllowedHosts.Contains(uri.Host)) return "blocked";
        return await _http.GetStringAsync(uri);
    }

    private static readonly string[] AllowedHosts = { "api.example.com" };

    // ---------------- OPEN_REDIRECT
    [HttpGet("vuln-redirect")]
    public IActionResult VulnRedirect([FromQuery] string returnUrl)
    {
        return Redirect(returnUrl); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("safe-redirect-local")]
    public IActionResult SafeRedirectLocal([FromQuery] string returnUrl)
    {
        if (!Url.IsLocalUrl(returnUrl)) return BadRequest();
        return Redirect(returnUrl);
    }

    [HttpGet("safe-redirect-localredirect")]
    public IActionResult SafeLocalRedirect([FromQuery] string returnUrl) => LocalRedirect(returnUrl);

    [HttpGet("safe-redirect-query")]
    public IActionResult SafeRedirectQuery([FromQuery] string error)
    {
        return Redirect("https://portal.example.com/settings?error=" + Uri.EscapeDataString(error));
    }

    // ---------------- XSS_RAW_HTML
    [HttpGet("vuln-xss-content")]
    public IActionResult VulnXssContent([FromQuery] string name)
    {
        return Content($"<h1>Hello {name}</h1>", "text/html"); // EXPECT: XSS_RAW_HTML
    }

    [HttpGet("vuln-xss-htmlstring")]
    public IHtmlContent VulnHtmlString([FromQuery] string bio) => new HtmlString(bio); // EXPECT: XSS_RAW_HTML

    [HttpGet("safe-xss-encoded")]
    public IActionResult SafeXssEncoded([FromQuery] string name)
    {
        return Content($"<h1>Hello {System.Net.WebUtility.HtmlEncode(name)}</h1>", "text/html");
    }

    [HttpGet("safe-xss-plain")]
    public IActionResult SafeXssPlain([FromQuery] string name) => Content($"Hello {name}", "text/plain");

    // ---------------- XXE
    public XmlReader VulnXxe(System.IO.Stream body)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse, // EXPECT: XXE
            XmlResolver = new XmlUrlResolver(), // EXPECT: XXE
        };
        return XmlReader.Create(body, settings);
    }

    public XmlReader SafeXml(System.IO.Stream body) =>
        XmlReader.Create(body, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });

    // ---------------- CERT_VALIDATION_DISABLED
    public HttpClient VulnCert()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true; // EXPECT: CERT_VALIDATION_DISABLED
        return new HttpClient(handler);
    }

    public HttpClientHandler VulnCertDangerous() => new()
    {
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator, // EXPECT: CERT_VALIDATION_DISABLED
    };

    public HttpClientHandler SafeCertPinned(string thumbprint) => new()
    {
        ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            errors == System.Net.Security.SslPolicyErrors.None || cert?.GetCertHashString() == thumbprint,
    };

    // ---------------- INSECURE_RANDOM
    public string VulnResetToken()
    {
        var rng = new Random(); // EXPECT: INSECURE_RANDOM
        return rng.Next(100000, 999999).ToString();
    }

    public string SafeResetToken() => RandomNumberGenerator.GetInt32(100000, 999999).ToString();

    public TimeSpan SafeRetryJitter() => TimeSpan.FromMilliseconds(new Random().Next(50, 250));

    // a shared Random field drawn in a token-named member
    private readonly Random _rng = new Random();

    public string NewApiToken()
    {
        return _rng.Next(100000, 999999).ToString(); // EXPECT: INSECURE_RANDOM
    }

    public int NextShuffleIndex(int n) => _rng.Next(n);
}

public static class AuthSetup
{
    // ---------------- JWT_VALIDATION_DISABLED
    public static TokenValidationParameters VulnJwt() => new()
    {
        ValidateIssuer = true,
        ValidateIssuerSigningKey = false, // EXPECT: JWT_VALIDATION_DISABLED
        ValidateLifetime = false, // EXPECT: JWT_VALIDATION_DISABLED
        RequireSignedTokens = false, // EXPECT: JWT_VALIDATION_DISABLED
    };

    public static TokenValidationParameters SafeJwt(SecurityKey key) => new()
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = key,
        ValidateLifetime = true,
    };

    // ---------------- CORS_PERMISSIVE
    public static void VulnCors(IServiceCollection services)
    {
        services.AddCors(o => o.AddPolicy("open", p =>
            p.SetIsOriginAllowed(_ => true).AllowAnyHeader().AllowCredentials())); // EXPECT: CORS_PERMISSIVE
    }

    public static void SafeCors(IServiceCollection services)
    {
        services.AddCors(o => o.AddPolicy("portal", p =>
            p.WithOrigins("https://portal.example.com").AllowAnyHeader().AllowCredentials()));
        services.AddCors(o => o.AddPolicy("public", p => p.AllowAnyOrigin().AllowAnyHeader()));
    }
}
