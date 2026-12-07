// FIXTURE-RULES: LDAP_INJ, XPATH_INJ, REGEX_INJECTION, INSECURE_COOKIE, LOG_SENSITIVE_DATA, JWT_HTTPS_METADATA_DISABLED
using System;
using System.DirectoryServices;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace VetGate.Fixtures;

[Authorize]
[ApiController]
[Route("api/injection-test")]
public sealed class InjectionVariantsController : ControllerBase
{
    private readonly ILogger<InjectionVariantsController> _log;
    private readonly XmlDocument _catalog = new();

    public InjectionVariantsController(ILogger<InjectionVariantsController> log) => _log = log;

    // ---------------- LDAP_INJ
    [HttpGet("vuln-ldap")]
    public IActionResult VulnLdap([FromQuery] string user)
    {
        var searcher = new DirectorySearcher();
        searcher.Filter = $"(&(objectClass=user)(sAMAccountName={user}))"; // EXPECT: LDAP_INJ
        return Ok(searcher.FindOne() != null);
    }

    [HttpGet("vuln-ldap-ctor")]
    public IActionResult VulnLdapCtor([FromQuery] string mail)
    {
        using var s = new DirectorySearcher("(mail=" + mail + ")"); // EXPECT: LDAP_INJ
        return Ok(s.FindOne() != null);
    }

    [HttpGet("safe-ldap")]
    public IActionResult SafeLdap([FromQuery] string user)
    {
        var searcher = new DirectorySearcher { Filter = $"(sAMAccountName={EscapeLdapFilter(user)})" }; // EXPECT: LDAP_INJ (low: escape helper body not visible)
        return Ok(searcher.FindOne() != null);
    }

    private static string EscapeLdapFilter(string v) => v.Replace("\\", "\\5c").Replace("*", "\\2a");

    // ---------------- XPATH_INJ
    [HttpGet("vuln-xpath")]
    public IActionResult VulnXpath([FromQuery] string sku)
    {
        var node = _catalog.SelectSingleNode($"//product[@sku='{sku}']"); // EXPECT: XPATH_INJ
        return Ok(node?.InnerText);
    }

    [HttpGet("safe-xpath")]
    public IActionResult SafeXpath() => Ok(_catalog.SelectNodes("//product[@active='true']")?.Count);

    // ---------------- REGEX_INJECTION
    [HttpGet("vuln-regex")]
    public IActionResult VulnRegex([FromQuery] string pattern, [FromQuery] string text)
    {
        return Ok(Regex.IsMatch(text, pattern)); // EXPECT: REGEX_INJECTION
    }

    [HttpGet("vuln-regex-ctor")]
    public IActionResult VulnRegexCtor([FromQuery] string q)
    {
        var rx = new Regex(q, RegexOptions.IgnoreCase); // EXPECT: REGEX_INJECTION
        return Ok(rx.IsMatch("abc"));
    }

    [HttpGet("safe-regex")]
    public IActionResult SafeRegex([FromQuery] string q, [FromQuery] string text)
    {
        var escaped = Regex.IsMatch(text, Regex.Escape(q));
        var fixedPattern = Regex.IsMatch(q, "^[a-z0-9-]{1,40}$");
        return Ok(escaped && fixedPattern);
    }

    // ---------------- INSECURE_COOKIE
    [HttpPost("vuln-cookie")]
    public IActionResult VulnCookie(string sessionToken)
    {
        Response.Cookies.Append("session", sessionToken, new CookieOptions
        {
            HttpOnly = false, // EXPECT: INSECURE_COOKIE
            Secure = false, // EXPECT: INSECURE_COOKIE
        });
        return Ok();
    }

    [HttpPost("safe-cookie")]
    public IActionResult SafeCookie()
    {
        Response.Cookies.Append("theme", "dark", new CookieOptions { HttpOnly = false, Secure = true });
        Response.Cookies.Append("sid", "x", new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict });
        return Ok();
    }

    // ---------------- LOG_SENSITIVE_DATA
    [HttpPost("vuln-log")]
    public IActionResult VulnLog([FromBody] LoginDto dto, string apiKey)
    {
        _log.LogInformation("Login {User} with {Password}", dto.User, dto.Password); // EXPECT: LOG_SENSITIVE_DATA
        _log.LogDebug("Using key {Key}", apiKey); // EXPECT: LOG_SENSITIVE_DATA
        return Ok();
    }

    [HttpPost("safe-log")]
    public IActionResult SafeLog([FromBody] LoginDto dto, string apiKey)
    {
        _log.LogInformation("Login {User}", dto.User);
        _log.LogWarning("Invalid key {Prefix}...", apiKey[..Math.Min(8, apiKey.Length)]);
        _log.LogDebug("Token type {Type}, expires {Exp}", dto.TokenType, dto.TokenExpiry);
        return Ok();
    }

    public sealed class LoginDto
    {
        public string User { get; set; } = "";
        public string Password { get; set; } = "";
        public string TokenType { get; set; } = "";
        public DateTime TokenExpiry { get; set; }
    }
}

public static class JwtSetup
{
    // ---------------- JWT_HTTPS_METADATA_DISABLED
    public static void Vuln(JwtBearerOptions o)
    {
        o.RequireHttpsMetadata = false; // EXPECT: JWT_HTTPS_METADATA_DISABLED
    }

    public static void SafeDevOnly(JwtBearerOptions o, Microsoft.Extensions.Hosting.IHostEnvironment env)
    {
        if (env.IsDevelopment())
            o.RequireHttpsMetadata = false;
    }
}
