using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class EchoController : Controller
{
    [HttpGet]
    public IActionResult Echo(string text)
    {
        return Content("<b>" + text + "</b>", "text/plain");
    }
}
