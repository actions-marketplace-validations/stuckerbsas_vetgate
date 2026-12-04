using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Ops.Controllers;

[ApiController]
public class ToolsController : ControllerBase
{
    [HttpGet("/tools/ping")]
    public IActionResult Ping(string host)
    {
        var psi = new ProcessStartInfo("ping") { RedirectStandardOutput = true, UseShellExecute = false };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("2");
        psi.ArgumentList.Add(host);
        using var p = Process.Start(psi)!;
        return Ok(p.StandardOutput.ReadToEnd());
    }
}
