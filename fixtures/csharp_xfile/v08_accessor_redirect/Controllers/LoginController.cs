using Microsoft.AspNetCore.Mvc;
using Shop.Web;

namespace Shop.Controllers;

public class LoginController : Controller
{
    private readonly RequestAccessor _request;

    public LoginController(RequestAccessor request)
    {
        _request = request;
    }

    [HttpPost("login/done")]
    public IActionResult Done()
    {
        var target = _request.ReturnTarget();
        return Redirect(target); // EXPECT: OPEN_REDIRECT
    }
}
