using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

public class SignInController : Controller
{
    private readonly IUserStore2 _store;
    public SignInController(IUserStore2 store) => _store = store;

    [HttpPost]
    public async Task<IActionResult> Authenticate(string user, string pwd)
    {
        var rec = await _store.Find(user);
        if (rec != null && rec.PasswordHash == Hasher.Hash(pwd))
        {
            await _store.Touch(user);
            return Ok();
        }
        return Unauthorized();
    }
}
