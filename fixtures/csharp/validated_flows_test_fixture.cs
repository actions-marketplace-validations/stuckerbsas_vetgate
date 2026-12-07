// FIXTURE-RULES: PATH_TRAVERSAL, SQL_INJ, SSRF, OPEN_REDIRECT, CMD_INJ
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using FluentValidation;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.ValidatedFlows;

public class Req { [Required] public string Name { get; set; } = ""; public string Url { get; set; } = ""; public string Id { get; set; } = ""; public string Mode { get; set; } = ""; }
public class ReqValidator : AbstractValidator<Req> { public ReqValidator() { RuleFor(x => x.Name).Matches("^[a-z]+$"); } }
public enum Kind { A, B }

[ApiController]
public class Validated : ControllerBase
{
    private const string Root = "/srv/data";
    private readonly HttpClient _http = new();
    private string _stored = "";
    private readonly List<string> _paths = new();
    private static readonly HashSet<string> Hosts = new() { "api.example.com" };

    // canonical containment, stored then read back
    [HttpGet("a")] public IActionResult A([FromQuery] string n)
    {
        var full = Path.GetFullPath(Path.Combine(Root, n));
        if (!full.StartsWith(Root + Path.DirectorySeparatorChar)) return BadRequest();
        _stored = full;
        return Ok(System.IO.File.ReadAllText(_stored));
    }
    [HttpGet("a2")] public IActionResult A2([FromQuery] string n)
    {
        var full = Path.GetFullPath(Path.Combine(Root, n));
        if (!full.StartsWith(Root + Path.DirectorySeparatorChar)) return BadRequest();
        _paths.Add(full);
        return Ok(System.IO.File.ReadAllText(_paths[0]));
    }
    [HttpGet("a3")] public IActionResult A3([FromQuery] string n) => Ok(System.IO.File.ReadAllText(Path.Combine(Root, Path.GetFileName(n))));
    // validator helpers
    private static bool Inside(string p) => Path.GetFullPath(p).StartsWith(Root + "/");
    private static void Ensure(string p) { if (!Path.GetFullPath(p).StartsWith(Root + "/")) throw new ArgumentException(); }
    private static string Clean(string p) { var f = Path.GetFullPath(Path.Combine(Root, p)); if (!f.StartsWith(Root + "/")) throw new ArgumentException(); return f; }
    [HttpGet("b1")] public IActionResult B1([FromQuery] string n) { if (!Inside(n)) return BadRequest(); return Ok(System.IO.File.ReadAllText(n)); }
    [HttpGet("b2")] public IActionResult B2([FromQuery] string n) { Ensure(n); return Ok(System.IO.File.ReadAllText(n)); }
    [HttpGet("b3")] public IActionResult B3([FromQuery] string n) => Ok(System.IO.File.ReadAllText(Clean(n)));
    // DTO holds validated value
    [HttpPost("c")] public IActionResult Cc([FromBody] Req r)
    {
        if (!ModelState.IsValid) return BadRequest(ModelState);
        return Ok(System.IO.File.ReadAllText(Path.Combine(Root, Path.GetFileName(r.Name))));
    }
    // parse to enum/int/guid
    // host allow-list via parsed Uri
    [HttpGet("f")] public async System.Threading.Tasks.Task<IActionResult> F([FromQuery] string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return BadRequest();
        return Ok(await _http.GetStringAsync(u));
    }
    [HttpGet("g")] public IActionResult G([FromQuery] string next) { if (!Url.IsLocalUrl(next)) return BadRequest(); return Redirect(next); }
    [HttpGet("g2")] public IActionResult G2([FromQuery] string next) => LocalRedirect(next);
    // allow-list of commands
    private static readonly string[] Tools = { "ls", "cat" };
    [HttpGet("h")] public IActionResult H([FromQuery] string tool) { if (!Tools.Contains(tool)) return BadRequest(); Process.Start(tool); return Ok(); }
    // Checks that do not validate: the result is ignored, the value is changed afterwards, or a different value is checked.
    [HttpGet("t1")] public IActionResult T1([FromQuery] string n) { var ok = Inside(n); return Ok(System.IO.File.ReadAllText(n)); } // EXPECT: PATH_TRAVERSAL
    [HttpGet("t2")] public IActionResult T2([FromQuery] string n, [FromQuery] string other)
    {
        if (!Inside(n)) return BadRequest();
        n = other;
        return Ok(System.IO.File.ReadAllText(n)); // EXPECT: PATH_TRAVERSAL
    }
    [HttpGet("t3")] public IActionResult T3([FromQuery] string n, [FromQuery] string other)
    {
        if (!Inside(other)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(n)); // EXPECT: PATH_TRAVERSAL
    }
    [HttpGet("t4")] public IActionResult T4([FromQuery] string next) { if (Url.IsLocalUrl(next)) { } return Redirect(next); } // EXPECT: OPEN_REDIRECT
}
