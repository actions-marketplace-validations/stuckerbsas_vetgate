using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

[Authorize]
public class ProfileController : Controller
{
    private readonly AppDb _db;
    public ProfileController(AppDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> UpdateProfile(ProfileModel model)
    {
        var user = await _db.Users.FindAsync(model.Id);
        user!.DisplayName = model.DisplayName;
        user.IsAdmin = model.IsAdmin;
        await _db.SaveChangesAsync();
        return RedirectToAction("Index");
    }
}
