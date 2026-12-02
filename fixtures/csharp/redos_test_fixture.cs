// FIXTURE-RULES: REDOS, REGEX_INJECTION
using System;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[Authorize]
[ApiController]
[Route("api/redos-test")]
public sealed partial class RedosVariantsController : ControllerBase
{
    private static readonly Regex NameRx = new Regex(@"^(\w+\s?)*$");
    private static readonly Regex NameRxTimeout = new Regex(@"^(\w+\s?)*$", RegexOptions.None, TimeSpan.FromMilliseconds(200));
    private static readonly Regex NameRxLinear = new Regex(@"^(\w+\s?)*$", RegexOptions.NonBacktracking);
    private static readonly Regex VersionRx = new Regex(@"^(\d+\.)+\d+$");
    private static readonly Regex QuotedRx = new(@"^""(?:[^""\\]+|\\.)*""$");
    private static readonly Regex PlainRx = new Regex(@"^[a-z]+$");
    private static readonly Regex SlugRx = new Regex(@"^[a-z0-9]+(?:-[a-z0-9]+)*$");

    [GeneratedRegex(@"^([a-z]+\.?)+@", RegexOptions.IgnoreCase)]
    private static partial Regex MailRx();

    // ---------------- vulnerable pattern on request data
    [HttpGet("name")]
    public IActionResult Name([FromQuery] string name)
    {
        return Ok(NameRx.IsMatch(name)); // EXPECT: REDOS
    }

    [HttpGet("static")]
    public IActionResult Static([FromQuery] string text)
    {
        return Ok(Regex.IsMatch(text, @"^(a+)+$")); // EXPECT: REDOS
    }

    [HttpGet("quoted")]
    public IActionResult Quoted([FromQuery] string text)
    {
        return Ok(QuotedRx.Match(text).Success); // EXPECT: REDOS
    }

    [HttpGet("generated")]
    public IActionResult Generated([FromQuery] string mail)
    {
        return Ok(MailRx().IsMatch(mail)); // EXPECT: REDOS
    }

    [HttpGet("inline")]
    public IActionResult Inline([FromQuery] string text)
    {
        var ok = new Regex("^(a|aa)+$").IsMatch(text); // EXPECT: REDOS
        return Ok(ok);
    }

    // ---------------- mitigated: timeout keeps it a low-severity note
    [HttpGet("timeout")]
    public IActionResult WithTimeout([FromQuery] string name)
    {
        return Ok(NameRxTimeout.IsMatch(name)); // EXPECT: REDOS
    }

    // ---------------- safe
    [HttpGet("linear")]
    public IActionResult Linear([FromQuery] string name)
    {
        return Ok(NameRxLinear.IsMatch(name)); // NonBacktracking: linear time
    }

    [HttpGet("version")]
    public IActionResult Version([FromQuery] string v)
    {
        return Ok(PlainRx.IsMatch(v)); // linear, single repeat: silent
    }

    [HttpGet("version2")]
    public IActionResult Version2([FromQuery] string v)
    {
        return Ok(VersionRx.IsMatch(v)); // EXPECT: REDOS
    }

    [HttpGet("constant")]
    public IActionResult Constant()
    {
        var text = "some constant text";
        return Ok(NameRx.IsMatch(text) && NameRx.IsMatch("abc")); // vulnerable pattern, own data: silent
    }

    [HttpGet("slug")]
    public IActionResult Slug([FromQuery] string slug)
    {
        return Ok(Regex.IsMatch(slug, @"^[a-z0-9]+(?:-[a-z0-9]+)*$", RegexOptions.None, TimeSpan.FromSeconds(1)));
    }

    // ---------------- no timeout on a repeating pattern, request data
    [HttpGet("notimeout")]
    public IActionResult NoTimeout([FromQuery] string slug)
    {
        return Ok(SlugRx.IsMatch(slug)); // EXPECT: REDOS
    }

    // ---------------- helper called with unknown data
    private static bool LooksLikeName(string input)
    {
        return NameRx.IsMatch(input); // EXPECT: REDOS
    }

    // ---------------- pattern from request data
    [HttpGet("search")]
    public IActionResult Search([FromQuery] string pattern, [FromQuery] string text)
    {
        var bad = Regex.IsMatch(text, pattern); // EXPECT: REGEX_INJECTION
        var good = Regex.IsMatch(text, Regex.Escape(pattern), RegexOptions.None, TimeSpan.FromSeconds(1));
        return Ok(bad && good);
    }
}
