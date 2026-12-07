using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class PagesController : ControllerBase
{
    private readonly IPageStore _pages;

    public PagesController(IPageStore pages)
    {
        _pages = pages;
    }

    [HttpGet("pages")]
    public IActionResult Get([FromQuery] string slug)
    {
        return Ok(_pages.Html(slug));
    }
}
