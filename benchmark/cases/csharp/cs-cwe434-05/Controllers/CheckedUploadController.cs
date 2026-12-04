using Microsoft.AspNetCore.Mvc;

namespace Media.Controllers;

public class CheckedUploadController : Controller
{
    private static readonly string[] AllowedExtensions = { ".png", ".jpg", ".jpeg", ".gif" };
    private readonly IWebHostEnvironment _env;
    public CheckedUploadController(IWebHostEnvironment env) { _env = env; }

    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file)
    {
        var ext = Path.GetExtension(file.FileName).ToLowerInvariant();
        if (!AllowedExtensions.Contains(ext)) return BadRequest();
        var target = Path.Combine(_env.WebRootPath, "uploads", Guid.NewGuid() + ext);
        using var fs = new FileStream(target, FileMode.Create);
        await file.CopyToAsync(fs);
        return Ok();
    }
}
