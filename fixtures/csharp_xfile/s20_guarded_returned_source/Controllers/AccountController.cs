using Microsoft.AspNetCore.Mvc;
using Shop.Web;

namespace Shop.Controllers;

public class AccountController : Controller
{
    [HttpPost("account/signed-in")]
    public IActionResult SignedIn()
    {
        var target = Request.Local(Url);
        return Redirect(target);
    }
}
