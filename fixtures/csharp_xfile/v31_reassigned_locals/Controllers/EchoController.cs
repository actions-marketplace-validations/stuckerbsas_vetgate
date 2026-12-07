using Microsoft.AspNetCore.Mvc;
using Shop.Services;

namespace Shop.Controllers;

public class EchoController : Controller
{
    private readonly EchoStore _s = new();

    [HttpGet("echo")]
    public IActionResult Get([FromQuery] string q)
    {
        var a = q;
        var b = "fixed";
        _s.Keep(b);
        b = a;
        a = "";
        _s.Keep(b);
        return Ok();
    }
}
