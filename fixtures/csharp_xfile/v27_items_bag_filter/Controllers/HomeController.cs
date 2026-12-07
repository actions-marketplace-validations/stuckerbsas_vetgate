using Microsoft.AspNetCore.Mvc;
using Shop.Filters;

namespace Shop.Controllers;

public class HomeController : Controller
{
    [HttpGet("/")]
    public IActionResult Index()
    {
        var campaign = HttpContext.Items[TrackingFilter.CampaignKey] as string ?? "none";
        var page = "<h1>Welcome, visitor from " + campaign + "</h1>";
        return Content(page, "text/html"); // EXPECT: XSS_RAW_HTML
    }
}
