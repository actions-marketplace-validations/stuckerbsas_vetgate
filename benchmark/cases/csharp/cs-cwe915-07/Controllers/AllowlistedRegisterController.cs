using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

public class AllowlistedRegisterController : Controller
{
    private static readonly string[] Allowed = { "Customer", "Seller" };
    private readonly AppDb _db;
    public AllowlistedRegisterController(AppDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Register(string email, string role)
    {
        if (!Allowed.Contains(role)) return BadRequest();
        _db.Users.Add(new AppUser { Email = email, Role = role });
        await _db.SaveChangesAsync();
        return Ok();
    }
}
