// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.IO;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[Authorize]
[ApiController]
[Route("api/path-test")]
public sealed class PathVariantsController : ControllerBase
{
    private const string BaseDir = @"C:\data\exports";

    // 1. VULNERABLE: request file name combined and read
    [HttpGet("vuln-read")]
    public IActionResult VulnRead([FromQuery] string name)
    {
        var path = Path.Combine(BaseDir, name);
        var text = System.IO.File.ReadAllText(path); // EXPECT: PATH_TRAVERSAL
        return Ok(text);
    }

    // 2. VULNERABLE: route value written directly
    [HttpPost("vuln-write/{folder}")]
    public IActionResult VulnWrite(string folder, [FromBody] string content)
    {
        System.IO.File.WriteAllText(Path.Combine(BaseDir, folder, "out.txt"), content); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }

    // 3. VULNERABLE: FileStream on Request.Query data
    [HttpGet("vuln-stream")]
    public IActionResult VulnStream()
    {
        var rel = Request.Query["file"].ToString();
        var fs = new FileStream(Path.Combine(BaseDir, rel), FileMode.Open); // EXPECT: PATH_TRAVERSAL
        return File(fs, "application/octet-stream");
    }

    // 4. VULNERABLE: Directory delete with request value
    [HttpDelete("vuln-dir")]
    public IActionResult VulnDir([FromQuery] string tenant)
    {
        Directory.Delete(BaseDir + "\\" + tenant, recursive: true); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }

    // 5. SAFE: reduced to file name with Path.GetFileName
    [HttpGet("safe-getfilename")]
    public IActionResult SafeGetFileName([FromQuery] string name)
    {
        var path = Path.Combine(BaseDir, Path.GetFileName(name));
        return Ok(System.IO.File.ReadAllText(path));
    }

    // 6. SAFE: GetFullPath + StartsWith(base) containment check
    [HttpGet("safe-fullpath")]
    public IActionResult SafeFullPath([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(BaseDir, name));
        if (!full.StartsWith(BaseDir, StringComparison.OrdinalIgnoreCase)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(full));
    }

    // 7. SAFE: allowlist switch maps input to fixed file names
    [HttpGet("safe-switch")]
    public IActionResult SafeSwitch([FromQuery] string format)
    {
        var (file, type) = format switch
        {
            "json" => ("report.json", "application/json"),
            _ => ("report.html", "text/html"),
        };
        return Ok(System.IO.File.ReadAllText(Path.Combine(BaseDir, file)));
    }

    // 8. SAFE: Guid route value (typed, cannot carry ../)
    [HttpGet("safe-guid/{id:guid}")]
    public IActionResult SafeGuid(Guid id)
    {
        return Ok(System.IO.File.Exists(Path.Combine(BaseDir, id.ToString(), "pack.json")));
    }

    // 9. SAFE: explicit ".." rejection guard
    [HttpGet("safe-dotdot")]
    public IActionResult SafeDotDot([FromQuery] string name)
    {
        if (name.Contains("..") || Path.IsPathRooted(name)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(Path.Combine(BaseDir, name)));
    }
}

public static class PathMinimalApi
{
    public static void Map(WebApplication app)
    {
        // 10. VULNERABLE: minimal API lambda parameter
        app.MapGet("/files/{name}", (string name) =>
            Results.Text(File.ReadAllText(Path.Combine(@"C:\data", name)))); // EXPECT: PATH_TRAVERSAL

        // 11. SAFE: internal path built only from constants and config
        app.MapGet("/version", () => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "version.txt")));
    }
}
