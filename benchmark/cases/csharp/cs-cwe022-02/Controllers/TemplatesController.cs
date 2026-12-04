using Microsoft.AspNetCore.Mvc;

namespace Portal.Controllers;

public class TemplatesController : Controller
{
    private readonly IWebHostEnvironment _env;
    public TemplatesController(IWebHostEnvironment env) => _env = env;

    public IActionResult Preview()
    {
        var name = Request.Query["name"];
        var html = System.IO.File.ReadAllText(Path.Combine(_env.WebRootPath, "templates", name!));
        return Content(html, "text/plain");
    }
}
