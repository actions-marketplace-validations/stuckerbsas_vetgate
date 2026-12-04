using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

[ApiController]
[Route("files")]
public class SafeFilesController : ControllerBase
{
    private readonly string _root = Path.Combine(AppContext.BaseDirectory, "storage");

    [HttpGet("download")]
    public IActionResult Download(string file)
    {
        var safe = Path.GetFileName(file);
        var path = Path.Combine(_root, safe);
        if (!System.IO.File.Exists(path)) return NotFound();
        return PhysicalFile(path, "application/octet-stream");
    }
}
