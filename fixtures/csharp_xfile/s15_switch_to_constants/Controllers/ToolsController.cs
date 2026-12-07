using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ToolsController : ControllerBase
{
    private readonly IToolRunner _runner;

    public ToolsController(IToolRunner runner)
    {
        _runner = runner;
    }

    [HttpPost("tools")]
    public IActionResult Run([FromForm] string kind)
    {
        _runner.Run(kind);
        return Ok();
    }
}
