using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class DownloadController : ControllerBase
{
    [HttpGet("download")]
    public IActionResult Get([FromQuery] string file)
    {
        var path = file.ToStoragePath("/var/shop/uploads");
        var bytes = System.IO.File.ReadAllBytes(path); // EXPECT: PATH_TRAVERSAL
        return File(bytes, "application/octet-stream");
    }
}
