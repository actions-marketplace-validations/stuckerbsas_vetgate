using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ArchiveController : ControllerBase
{
    private readonly ZipService _zip;

    public ArchiveController(ZipService zip)
    {
        _zip = zip;
    }

    [HttpGet("zip")]
    public IActionResult Get([FromQuery] string folder)
    {
        return Ok(_zip.Pack(folder));
    }
}
