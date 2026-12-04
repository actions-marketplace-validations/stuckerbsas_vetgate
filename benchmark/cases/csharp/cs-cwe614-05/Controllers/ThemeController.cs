using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class ThemeController : Controller
{
    [HttpPost]
    public IActionResult Set(string theme)
    {
        Response.Cookies.Append("theme", theme, new CookieOptions { HttpOnly = false, Secure = true, SameSite = SameSiteMode.Lax });
        return Ok();
    }
}
