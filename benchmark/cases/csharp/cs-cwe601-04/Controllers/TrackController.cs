using Microsoft.AspNetCore.Mvc;

namespace Links.Controllers;

public class TrackController : Controller
{
    private static string Build(string url, string campaign)
    {
        return url + (url.Contains('?') ? "&" : "?") + "c=" + campaign;
    }

    [HttpGet]
    public IActionResult Click([FromQuery] string url, [FromQuery] string campaign)
    {
        return RedirectPermanent(Build(url, campaign));
    }
}
