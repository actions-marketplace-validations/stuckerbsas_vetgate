// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.IO;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[ApiController]
public sealed class TaintFlowController : ControllerBase
{
    private string GetName() { return Request.Query["name"]; }

    private string GetSafe() { return "report.txt"; }

    // Taint set in one branch survives a clean assignment in the sibling branch.
    [HttpGet("branch")]
    public IActionResult Branch(bool flag)
    {
        string data;
        if (flag) { data = Request.Query["name"]; } else { data = null; }
        return Ok(File.ReadAllText(data)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("try")]
    public IActionResult TryCatch()
    {
        string data;
        try { data = Request.Query["name"]; } catch (Exception) { data = null; }
        return Ok(File.ReadAllText(data)); // EXPECT: PATH_TRAVERSAL
    }

    // Straight-line clean assignment still clears taint.
    [HttpGet("straight")]
    public IActionResult Straight()
    {
        string data = Request.Query["name"];
        data = "report.txt";
        return Ok(File.ReadAllText(data));
    }

    // Same-file getter that returns request data.
    [HttpGet("getter")]
    public IActionResult Getter()
    {
        string name = GetName();
        return Ok(File.ReadAllText(name)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("safe-getter")]
    public IActionResult SafeGetter()
    {
        string name = GetSafe();
        return Ok(File.ReadAllText(name));
    }
}
