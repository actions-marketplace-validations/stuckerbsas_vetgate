using Microsoft.AspNetCore.Mvc;
using Shop.Policy;
using Shop.Services;

namespace Shop.Controllers;

[ApiController]
public class ToolController : ControllerBase
{
    private readonly ToolService _tools = new();

    [HttpPost("tools/run")]
    public IActionResult Run([FromForm] string tool)
    {
        _tools.Launch(ToolPolicy.Resolve(tool));
        return Accepted();
    }
}
