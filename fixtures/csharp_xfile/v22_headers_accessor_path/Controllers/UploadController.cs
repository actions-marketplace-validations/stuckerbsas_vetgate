using Microsoft.AspNetCore.Mvc;
using Shop.Web;

namespace Shop.Controllers;

[ApiController]
public class UploadController : ControllerBase
{
    private readonly UploadContext _context;

    public UploadController(UploadContext context)
    {
        _context = context;
    }

    [HttpPost("upload")]
    public IActionResult Post()
    {
        var name = _context.RequestedName();
        System.IO.File.WriteAllText(Path.Combine("/srv/uploads", name), "data"); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }
}
