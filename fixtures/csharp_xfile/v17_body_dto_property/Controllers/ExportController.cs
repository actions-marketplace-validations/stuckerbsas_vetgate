using Microsoft.AspNetCore.Mvc;
using Shop.Models;

namespace Shop.Controllers;

[ApiController]
public class ExportController : ControllerBase
{
    private readonly ExportService _export;

    public ExportController(ExportService export)
    {
        _export = export;
    }

    [HttpPost("export")]
    public IActionResult Post([FromBody] ExportRequest request)
    {
        _export.Write(request);
        return Ok();
    }
}
