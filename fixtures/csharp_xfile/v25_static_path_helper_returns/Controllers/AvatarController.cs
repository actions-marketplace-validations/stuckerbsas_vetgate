using Microsoft.AspNetCore.Mvc;
using Shop.Storage;

namespace Shop.Controllers;

[ApiController]
public class AvatarController : ControllerBase
{
    [HttpGet("avatar")]
    public IActionResult Get([FromQuery] string user)
    {
        var path = AvatarPaths.For(user);
        return PhysicalFile(path, "image/png"); // EXPECT: PATH_TRAVERSAL
    }
}
