using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

public class GeneratedNameController : Controller
{
    [HttpPost]
    public async Task<IActionResult> Post(IFormFile file)
    {
        var id = Guid.NewGuid().ToString("N");
        var path = Path.Combine("/var/data/blobs", id + ".bin");
        await using var fs = System.IO.File.Create(path);
        await file.CopyToAsync(fs);
        return Ok(id);
    }
}
