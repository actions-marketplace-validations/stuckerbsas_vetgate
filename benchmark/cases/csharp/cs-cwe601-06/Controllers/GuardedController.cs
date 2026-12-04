using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class GuardedController : Controller
{
    [HttpGet]
    public IActionResult Back(string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    public IActionResult Next(string to)
    {
        if (to.StartsWith("/") && !to.StartsWith("//")) return Redirect(to);
        return Redirect("/");
    }
}
