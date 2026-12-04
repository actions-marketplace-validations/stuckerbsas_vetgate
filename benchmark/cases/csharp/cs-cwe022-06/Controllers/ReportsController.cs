using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

public class ReportsController : Controller
{
    private readonly string _baseDir = Path.GetFullPath("/var/app/reports");

    [HttpGet]
    public IActionResult Open(string rel)
    {
        var full = Path.GetFullPath(Path.Combine(_baseDir, rel));
        if (!full.StartsWith(_baseDir, StringComparison.Ordinal)) return Forbid();
        return PhysicalFile(full, "application/pdf");
    }
}
