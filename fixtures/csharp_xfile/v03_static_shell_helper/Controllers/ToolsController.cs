using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ToolsController : ControllerBase
{
    [HttpPost("tools/ping")]
    public IActionResult Ping([FromForm] string host)
    {
        var output = ShellRunner.Run("ping -c 1 " + host);
        return Ok(output);
    }
}
