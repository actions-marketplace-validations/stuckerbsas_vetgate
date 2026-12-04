using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

public class LoginController : Controller
{
    private readonly SignInManager<AppUser> _signIn;
    public LoginController(SignInManager<AppUser> signIn) { _signIn = signIn; }

    [HttpPost]
    public async Task<IActionResult> Login(string email, string password)
    {
        var r = await _signIn.PasswordSignInAsync(email, password, false, lockoutOnFailure: false);
        return r.Succeeded ? RedirectToAction("Index", "Home") : View();
    }
}
