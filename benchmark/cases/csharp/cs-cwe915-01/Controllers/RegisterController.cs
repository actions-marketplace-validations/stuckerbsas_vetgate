using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

[ApiController]
[Route("api/auth")]
public class RegisterController : ControllerBase
{
    private readonly AppDb _db;
    public RegisterController(AppDb db) { _db = db; }

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterDto dto)
    {
        var user = new AppUser
        {
            Email = dto.Email,
            PasswordHash = Hasher.Hash(dto.Password),
            Role = dto.Role
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return Ok(user.Id);
    }
}

public record RegisterDto(string Email, string Password, string Role);
