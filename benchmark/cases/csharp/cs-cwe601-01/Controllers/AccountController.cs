using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class AccountController : Controller
{
    private readonly ISignInService _signIn;
    public AccountController(ISignInService signIn) => _signIn = signIn;

    [HttpPost]
    public async Task<IActionResult> Login(string user, string pass, string returnUrl)
    {
        if (!await _signIn.Check(user, pass)) return View();
        return Redirect(returnUrl);
    }
}
