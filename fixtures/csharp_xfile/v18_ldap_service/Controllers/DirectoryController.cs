using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class DirectoryController : ControllerBase
{
    private readonly IUserDirectory _directory;

    public DirectoryController(IUserDirectory directory)
    {
        _directory = directory;
    }

    [HttpGet("directory/user")]
    public IActionResult Find([FromQuery] string login)
    {
        return Ok(_directory.Lookup(login));
    }
}
