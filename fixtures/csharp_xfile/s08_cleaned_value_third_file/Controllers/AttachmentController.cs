using Microsoft.AspNetCore.Mvc;
using Shop.Text;

namespace Shop.Controllers;

[ApiController]
public class AttachmentController : ControllerBase
{
    private readonly IAttachmentStore _attachments;

    public AttachmentController(IAttachmentStore attachments)
    {
        _attachments = attachments;
    }

    [HttpGet("attachment")]
    public IActionResult Get([FromQuery] string file)
    {
        var leaf = FileNames.LeafOnly(file);
        return Ok(_attachments.Read(leaf));
    }
}
