using Microsoft.AspNetCore.Mvc;
using Shop.Text;
using Shop.Views;

namespace Shop.Controllers;

public class BannerController : Controller
{
    private readonly BannerBuilder _builder = new();

    [HttpGet("banner")]
    public IActionResult Show([FromQuery] string name)
    {
        var html = _builder.Build(Markup.Safe(name));
        return Content(html, "text/html");
    }
}
