using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

[ApiController]
[Route("api/attachments")]
public class AttachmentsController : ControllerBase
{
    private readonly string _dir = "/var/data/attachments";

    [HttpPost]
    public async Task<IActionResult> Post(IFormFile attachment)
    {
        var path = Path.Combine(_dir, attachment.FileName);
        await using var stream = System.IO.File.Create(path);
        await attachment.CopyToAsync(stream);
        return Accepted();
    }
}
