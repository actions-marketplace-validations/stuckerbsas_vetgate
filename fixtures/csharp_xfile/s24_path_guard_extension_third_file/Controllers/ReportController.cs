using Microsoft.AspNetCore.Mvc;
using Shop.Guards;
using Shop.Storage;

namespace Shop.Controllers;

[ApiController]
public class ReportController : ControllerBase
{
    private readonly ReportStore _store = new();

    [HttpGet("reports")]
    public IActionResult Get([FromQuery] string name)
    {
        return Ok(_store.Read(name.UnderReports()));
    }
}
