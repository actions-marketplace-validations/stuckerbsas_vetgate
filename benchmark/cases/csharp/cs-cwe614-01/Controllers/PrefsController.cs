using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class PrefsController : Controller
{
    [HttpPost]
    public IActionResult Save(string lang)
    {
        Response.Cookies.Append("lang", lang, new CookieOptions
        {
            Secure = false,
            Expires = DateTimeOffset.UtcNow.AddDays(30)
        });
        return Ok();
    }
}
