using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class SafeGreetController : Controller
{
    [HttpGet]
    public IActionResult Hello(string name)
    {
        var enc = HtmlEncoder.Default.Encode(name);
        return Content($"<h1>Hello {enc}</h1>", "text/html");
    }
}
