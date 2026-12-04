using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class GreetController : Controller
{
    [HttpGet]
    public IActionResult Hello(string name)
    {
        return Content($"<h1>Hello {name}</h1>", "text/html");
    }
}
