using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Ops.Controllers;

[ApiController]
public class DiagController : ControllerBase
{
    [HttpGet("/diag/ping")]
    public IActionResult Ping(string host)
    {
        var p = Process.Start("cmd.exe", "/c ping -n 2 " + host);
        p.WaitForExit();
        return Ok(p.ExitCode);
    }
}
