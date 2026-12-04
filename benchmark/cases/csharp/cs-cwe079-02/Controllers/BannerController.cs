using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class BannerController : Controller
{
    private static HtmlString Wrap(string s) => new HtmlString("<div class='b'>" + s + "</div>");

    public IActionResult Show()
    {
        var msg = Request.Query["msg"].ToString();
        ViewData["Banner"] = Wrap(msg);
        return View();
    }
}
