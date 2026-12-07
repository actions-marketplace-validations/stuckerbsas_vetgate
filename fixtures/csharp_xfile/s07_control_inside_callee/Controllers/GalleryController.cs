using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class GalleryController : ControllerBase
{
    private readonly IImageStore _images;

    public GalleryController(IImageStore images)
    {
        _images = images;
    }

    [HttpGet("gallery")]
    public IActionResult Get([FromQuery] string picture)
    {
        return File(_images.Bytes(picture), "image/jpeg");
    }
}
