using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

public class LockoutLoginController : Controller
{
    private readonly SignInManager<AppUser> _signIn;
    public LockoutLoginController(SignInManager<AppUser> signIn) { _signIn = signIn; }

    [HttpPost]
    public async Task<IActionResult> Login(string email, string password)
    {
        var r = await _signIn.PasswordSignInAsync(email, password, false, lockoutOnFailure: true);
        if (r.IsLockedOut) return StatusCode(423);
        return r.Succeeded ? RedirectToAction("Index", "Home") : View();
    }
}
