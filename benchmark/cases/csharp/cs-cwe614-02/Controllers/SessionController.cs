using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class SessionController : Controller
{
    [HttpPost]
    public IActionResult Start(string userId)
    {
        var opts = new CookieOptions { Path = "/", Secure = true, HttpOnly = false };
        Response.Cookies.Append("session_id", Guid.NewGuid().ToString(), opts);
        return Ok();
    }
}
