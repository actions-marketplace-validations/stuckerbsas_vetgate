// FIXTURE-RULES: LOG_SENSITIVE_DATA, EXCEPTION_DETAILS_IN_RESPONSE, INSECURE_COOKIE, INSECURE_RANDOM
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace VetGate.Fixtures.VariantsSecrets;

public sealed class Login { public string User { get; set; } = ""; public string Password { get; set; } = ""; public string Note { get; set; } = ""; }
public sealed record Card(string Id, string CardNumber);
public sealed class Payment { public string OrderId { get; set; } = ""; public string CardNumber { get; set; } = ""; public string Cvv { get; set; } = ""; }

[ApiController]
public class SecretVariants : ControllerBase
{
    private readonly ILogger<SecretVariants> _log;
    private readonly Random _rng = new();
    public SecretVariants(ILogger<SecretVariants> log) { _log = log; }

    // ---- secrets reaching a log call in different shapes
    [HttpPost("a1")] public void A1(Login l) { _log.LogInformation("login {P}", l.Password); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("a2")] public void A2(Login l) { var p = l.Password; var msg = "pw=" + p; _log.LogWarning(msg); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("a3")] public void A3(Payment p) { _log.LogInformation("{S}", Describe(p)); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("a4")] public void A4(Payment p) { var parts = new List<string>(); parts.Add($"card={p.CardNumber}"); _log.LogInformation(string.Join(",", parts)); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("a5")] public void A5(Payment p) { var sb = new StringBuilder(); sb.Append("cvv:").Append(p.Cvv); _log.LogDebug(sb.ToString()); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("a6")] public void A6(Login l) { _log.LogInformation("login {P}", Mask(l.Password)); }
    [HttpPost("a7")] public void A7(Login l) { _log.LogInformation("login {U} {N}", l.User, l.Note); }
    [HttpPost("a8")] public void A8(Payment p) { _log.LogInformation("{S}", Redact(p)); }
    [HttpPost("a9")] public void A9(Payment p) { _log.LogInformation("order {O}", p.OrderId); }
    private static string Describe(Payment p) => $"order={p.OrderId} card={p.CardNumber}";
    private static string Mask(string s) => s.Length > 2 ? s.Substring(0, 2) + "***" : "***";
    private static string Redact(Payment p) => $"order={p.OrderId} card=****";

    // ---- whole objects logged: a copy that keeps the secret is still the secret, a redacting rebuild is not
    private static Card Copy(Card c) => new Card(c.Id, c.CardNumber);
    private static Card Scrub(Card c) { var r = new Card(c.Id, "****"); return r; }
    private static Card Hide(Card c) => c with { CardNumber = "****" };
    [HttpPost("o1")] public void O1(Card c) { _log.LogInformation("card {@C}", c); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("o2")] public void O2(Card c) { var copy = Copy(c); _log.LogInformation("card {@C}", copy); } // EXPECT: LOG_SENSITIVE_DATA
    [HttpPost("o3")] public void O3(Card c) { var copy = Hide(c); _log.LogInformation("card {@C}", copy); }
    [HttpPost("o4")] public void O4(Card c) { var copy = c with { CardNumber = "****" }; _log.LogInformation("card {@C}", copy); }
    [HttpPost("o5")] public void O5(Card c) { var copy = c with { Id = "x" }; _log.LogInformation("card {@C}", copy); } // EXPECT: LOG_SENSITIVE_DATA

    // ---- exception text reaching a response
    [HttpGet("e1")] public IActionResult E1() { try { Work(); return Ok(); } catch (Exception ex) { return StatusCode(500, ex.ToString()); } } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    [HttpGet("e2")] public IActionResult E2() { try { Work(); return Ok(); } catch (Exception ex) { var body = new { error = ex.Message }; return BadRequest(body); } } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    [HttpGet("e3")] public IActionResult E3() { try { Work(); return Ok(); } catch (Exception ex) { var d = Wrap(ex); return Problem(detail: d.Text); } } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    [HttpGet("e4")] public IActionResult E4() { try { Work(); return Ok(); } catch (Exception ex) { var lines = new List<string> { ex.StackTrace ?? "" }; return Ok(string.Join("\n", lines)); } } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    [HttpGet("e5")] public IActionResult E5() { try { Work(); return Ok(); } catch (Exception ex) { _log.LogError(ex, "failed"); return StatusCode(500, "unexpected error"); } }
    [HttpGet("e6")] public IActionResult E6() { try { Work(); return Ok(); } catch (Exception ex) { var id = Guid.NewGuid(); _log.LogError(ex, "failed {Id}", id); return Problem(detail: id.ToString()); } }
    private sealed record Err(string Text);
    private static Err Wrap(Exception e) => new Err(e.Message + e.StackTrace);
    private static void Work() { }

    // ---- cookie options built elsewhere
    private static CookieOptions Base() => new CookieOptions { Path = "/", HttpOnly = true };
    private static CookieOptions Extend(CookieOptions o) { o.IsEssential = true; return o; }
    [HttpPost("c1")] public void C1() { Response.Cookies.Append("session_id", "x", Extend(Base())); } // EXPECT: INSECURE_COOKIE
    [HttpPost("c2")] public void C2() { var o = Base(); Response.Cookies.Append("auth", "x", o); } // EXPECT: INSECURE_COOKIE
    [HttpPost("c3")] public void C3() { Response.Cookies.Append("theme", "dark", Base()); }

    // ---- randomness for secrets, direct and through helpers
    private char Pick() => "ABCDEFGH"[_rng.Next(8)];
    private string Chunk(int n) { var sb = new StringBuilder(); for (var i = 0; i < n; i++) sb.Append(Pick()); return sb.ToString(); }
    private string Build() => Chunk(4) + "-" + Chunk(4);
    private static string Safe() => Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
    [HttpPost("r1")] public string R1() { var code = Build(); return code; } // EXPECT: INSECURE_RANDOM
    [HttpPost("r2")] public string R2() { var token = Chunk(16); return token; } // EXPECT: INSECURE_RANDOM
    [HttpPost("r3")] public string R3() { var token = Safe(); return token; }
    [HttpPost("r4")] public string R4() { var label = Build(); return label; }
}

// ---- exceptions reaching the client through global handlers
public sealed class LeakyFilter : Microsoft.AspNetCore.Mvc.Filters.IExceptionFilter
{
    public void OnException(Microsoft.AspNetCore.Mvc.Filters.ExceptionContext context)
    {
        context.Result = new ObjectResult(new { error = context.Exception.ToString() }) { StatusCode = 500 }; // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }
}

public sealed class QuietFilter : Microsoft.AspNetCore.Mvc.Filters.IExceptionFilter
{
    private readonly ILogger<QuietFilter> _log;
    public QuietFilter(ILogger<QuietFilter> log) { _log = log; }
    public void OnException(Microsoft.AspNetCore.Mvc.Filters.ExceptionContext context)
    {
        _log.LogError(context.Exception, "unhandled");
        context.Result = new ObjectResult(new { error = "unexpected error" }) { StatusCode = 500 };
    }
}

public sealed class LeakyHandler : Microsoft.AspNetCore.Diagnostics.IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext http, Exception exception, System.Threading.CancellationToken ct)
    {
        var text = exception.StackTrace;
        await http.Response.WriteAsJsonAsync(new { detail = text }, ct); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        return true;
    }
}

public sealed class QuietHandler : Microsoft.AspNetCore.Diagnostics.IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext http, Exception exception, System.Threading.CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await http.Response.WriteAsJsonAsync(new { detail = "unexpected error", id }, ct);
        return true;
    }
}
