// FIXTURE-RULES: CMD_INJ
using System.Diagnostics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[Authorize]
[ApiController]
[Route("api/cmd-test")]
public sealed class CmdVariantsController : ControllerBase
{
    private const string ToolPath = @"C:\tools\convert.exe";

    // 1. VULNERABLE: request parameter used as the executable
    [HttpPost("vuln-exe")]
    public IActionResult VulnExe([FromQuery] string tool)
    {
        Process.Start(tool); // EXPECT: CMD_INJ
        return Ok();
    }

    // 2. VULNERABLE: request parameter interpolated into the arguments
    [HttpPost("vuln-args")]
    public IActionResult VulnArgs([FromQuery] string fileName)
    {
        Process.Start("cmd.exe", $"/c type {fileName}"); // EXPECT: CMD_INJ
        return Ok();
    }

    // 3. VULNERABLE: taint flows through a local into ProcessStartInfo initializer
    [HttpPost("vuln-psi-init")]
    public IActionResult VulnPsiInit([FromBody] string host)
    {
        var target = host.Trim();
        var psi = new ProcessStartInfo
        {
            FileName = "ping",
            Arguments = "-n 1 " + target, // EXPECT: CMD_INJ
        };
        using var p = Process.Start(psi);
        return Ok();
    }

    // 4. VULNERABLE: request data assigned to psi.Arguments after construction
    [HttpPost("vuln-psi-assign")]
    public IActionResult VulnPsiAssign()
    {
        var psi = new ProcessStartInfo(ToolPath);
        psi.Arguments = Request.Query["args"]; // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    // 5. MEDIUM: non-request local, but command line built by interpolation
    public void RunExport(string exportDir)
    {
        var psi = new ProcessStartInfo(ToolPath, $"--out \"{exportDir}\""); // EXPECT: CMD_INJ
        Process.Start(psi);
    }

    // 6. SAFE: constant executable and constant arguments
    public void SafeConstant()
    {
        Process.Start(ToolPath, "--version");
        var psi = new ProcessStartInfo { FileName = "dotnet", Arguments = "--info" };
        Process.Start(psi);
    }

    // 7. SAFE: ArgumentList.Add with a fixed executable (no shell parsing)
    [HttpPost("safe-argumentlist")]
    public IActionResult SafeArgumentList([FromQuery] string fileName)
    {
        var psi = new ProcessStartInfo(ToolPath);
        psi.ArgumentList.Add("--input");
        psi.ArgumentList.Add(fileName);
        Process.Start(psi);
        return Ok();
    }

    // 8. SAFE: request value reduced to a typed integer before use
    [HttpPost("safe-typed")]
    public IActionResult SafeTyped([FromQuery] string count)
    {
        var n = int.Parse(count);
        Process.Start(ToolPath, "--count " + n.ToString());
        return Ok();
    }
}
