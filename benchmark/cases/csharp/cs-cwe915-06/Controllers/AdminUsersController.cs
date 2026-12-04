using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

[Authorize(Roles = "Admin")]
[Route("admin/users")]
public class AdminUsersController : Controller
{
    private readonly AppDb _db;
    public AdminUsersController(AppDb db) => _db = db;

    [HttpPost("promote")]
    public async Task<IActionResult> Promote(int id, string role)
    {
        var u = await _db.Users.FindAsync(id);
        u!.Role = role;
        await _db.SaveChangesAsync();
        return Ok();
    }
}
