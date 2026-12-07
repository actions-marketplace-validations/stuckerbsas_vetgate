using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class LogsController : ControllerBase
{
    private readonly LogReader _logs;

    public LogsController(LogReader logs)
    {
        _logs = logs;
    }

    [HttpGet("logs")]
    public IActionResult Get()
    {
        var text = _logs.Open(Request.Query["file"]);
        return Ok(text);
    }
}
