using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ReportsController : DocumentControllerBase
{
    [HttpGet("reports/show")]
    public IActionResult Show([FromQuery] string report)
    {
        return Serve(report);
    }
}
