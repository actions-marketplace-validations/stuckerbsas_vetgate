using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

[ApiController]
[Route("files")]
public class FilesController : ControllerBase
{
    private readonly IWebHostEnvironment _env;
    public FilesController(IWebHostEnvironment env) { _env = env; }

    [HttpGet("download")]
    public IActionResult Download(string file)
    {
        var path = Path.Combine(_env.ContentRootPath, "storage", file);
        return PhysicalFile(path, "application/octet-stream");
    }
}
