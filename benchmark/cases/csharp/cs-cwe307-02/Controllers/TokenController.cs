using Microsoft.AspNetCore.Mvc;

namespace Accounts.Controllers;

[ApiController]
[Route("api/auth")]
public class TokenController : ControllerBase
{
    private readonly AppDb _db;
    public TokenController(AppDb db) { _db = db; }

    [HttpPost("token")]
    public IActionResult Issue(LoginDto dto)
    {
        var u = _db.Users.FirstOrDefault(x => x.Email == dto.Email);
        if (u == null || !BCrypt.Net.BCrypt.Verify(dto.Password, u.PasswordHash))
            return Unauthorized();
        return Ok(Jwt.For(u));
    }
}

public record LoginDto(string Email, string Password);
