using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers;

[ApiController]
[Route("api/users")]
public class UserLookupController : ControllerBase
{
    private readonly ShopDbContext _db;
    public UserLookupController(ShopDbContext db) => _db = db;

    [HttpGet("search")]
    public async Task<IActionResult> Search(string name)
    {
        var users = await _db.Users
            .FromSqlInterpolated($"SELECT * FROM Users WHERE DisplayName = {name}")
            .ToListAsync();
        return Ok(users);
    }
}
