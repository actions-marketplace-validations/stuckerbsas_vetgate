using Microsoft.AspNetCore.Mvc;

namespace Media.Controllers;

public class UploadController : Controller
{
    private readonly IWebHostEnvironment _env;
    public UploadController(IWebHostEnvironment env) { _env = env; }

    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file)
    {
        var target = Path.Combine(_env.WebRootPath, "uploads", file.FileName);
        using var fs = new FileStream(target, FileMode.Create);
        await file.CopyToAsync(fs);
        return Ok("/uploads/" + file.FileName);
    }
}
