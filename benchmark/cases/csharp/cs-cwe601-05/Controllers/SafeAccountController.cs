using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class SafeAccountController : Controller
{
    [HttpPost]
    public IActionResult Login(string user, string returnUrl)
    {
        if (string.IsNullOrEmpty(user)) return View();
        return LocalRedirect(returnUrl ?? "/");
    }
}
