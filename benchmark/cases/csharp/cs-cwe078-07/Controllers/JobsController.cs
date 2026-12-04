using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Ops.Controllers;

public class JobsController : Controller
{
    [HttpPost]
    public IActionResult Kill([FromForm] string pid, [FromForm] string jobId)
    {
        if (!int.TryParse(pid, out var n)) return BadRequest();
        if (!Guid.TryParse(jobId, out var g)) return BadRequest();
        var p = Process.Start("kill", $"-TERM {n}");
        var q = Process.Start("jobctl", $"cancel {g}");
        return Ok(new { p?.Id, q?.Id });
    }
}
