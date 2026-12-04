using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

public class LoginPageController : Controller
{
    [HttpGet]
    public IActionResult ShowLoginForm(string? returnUrl)
    {
        ViewData["ReturnUrl"] = returnUrl;
        return View("Login");
    }
}
