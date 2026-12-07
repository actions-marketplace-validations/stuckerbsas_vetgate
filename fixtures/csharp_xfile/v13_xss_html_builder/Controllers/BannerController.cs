using Microsoft.AspNetCore.Mvc;
using Shop.Rendering;

namespace Shop.Controllers;

[ApiController]
public class BannerController : ControllerBase
{
    private readonly BannerRenderer _renderer;

    public BannerController(BannerRenderer renderer)
    {
        _renderer = renderer;
    }

    [HttpGet("banner")]
    public IActionResult Get([FromQuery] string title)
    {
        var html = _renderer.Render(title);
        return Content(html, "text/html"); // EXPECT: XSS_RAW_HTML
    }
}
