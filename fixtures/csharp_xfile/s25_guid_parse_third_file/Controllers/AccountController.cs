using Microsoft.AspNetCore.Mvc;
using Shop.Data;
using Shop.Ids;

namespace Shop.Controllers;

[ApiController]
public class AccountController : ControllerBase
{
    private readonly AccountRepository _repo = new();

    [HttpDelete("accounts")]
    public IActionResult Remove([FromQuery] string id)
    {
        _repo.Delete(IdParser.Require(id).ToString());
        return NoContent();
    }
}
