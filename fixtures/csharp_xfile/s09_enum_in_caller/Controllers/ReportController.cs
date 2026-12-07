using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public enum ReportKind { Daily, Weekly, Monthly }

[ApiController]
public class ReportController : ControllerBase
{
    private readonly IReportStore _reports;

    public ReportController(IReportStore reports)
    {
        _reports = reports;
    }

    [HttpGet("report")]
    public IActionResult Get([FromQuery] string kind)
    {
        if (!Enum.TryParse<ReportKind>(kind, out var parsed))
        {
            return BadRequest();
        }
        return Ok(_reports.Read(parsed.ToString()));
    }
}
