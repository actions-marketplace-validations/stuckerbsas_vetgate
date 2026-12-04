using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class SecureSessionController : Controller
{
    [HttpPost]
    public IActionResult Start()
    {
        Response.Cookies.Append("session_id", Guid.NewGuid().ToString(), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict
        });
        return Ok();
    }
}
