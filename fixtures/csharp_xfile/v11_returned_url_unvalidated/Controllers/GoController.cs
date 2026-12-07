using Microsoft.AspNetCore.Mvc;
using Shop.Navigation;

namespace Shop.Controllers;

public class GoController : Controller
{
    private readonly Navigator _nav;

    public GoController(Navigator nav)
    {
        _nav = nav;
    }

    [HttpGet("go")]
    public IActionResult Go([FromQuery] string next)
    {
        var target = _nav.Normalize(next);
        return Redirect(target); // EXPECT: OPEN_REDIRECT
    }
}
