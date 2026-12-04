using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Identity;

namespace Accounts.Controllers;

[ApiController]
[Route("api/users")]
public class SignupController : ControllerBase
{
    private readonly UserManager<AppUser> _users;
    public SignupController(UserManager<AppUser> users) { _users = users; }

    [HttpPost("signup")]
    public async Task<IActionResult> Signup([FromBody] AppUser newUser, [FromQuery] string password)
    {
        var result = await _users.CreateAsync(newUser, password);
        return result.Succeeded ? Ok() : BadRequest(result.Errors);
    }
}
