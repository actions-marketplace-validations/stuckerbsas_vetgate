using Microsoft.AspNetCore.Mvc;

namespace Media.Controllers;

public class FaviconController : Controller
{
    [HttpPost]
    public async Task<IActionResult> Set(IFormFile icon)
    {
        if (!icon.FileName.EndsWith(".ico", StringComparison.OrdinalIgnoreCase) && !icon.FileName.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
            return BadRequest();
        var dest = Path.Combine("wwwroot", "uploads", icon.FileName);
        await using var fs = new FileStream(dest, FileMode.Create);
        await icon.CopyToAsync(fs);
        return Ok();
    }
}
