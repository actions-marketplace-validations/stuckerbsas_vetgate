using Microsoft.AspNetCore.Mvc;
using Shop.Models;

namespace Shop.Controllers;

[ApiController]
public class PreviewController : ControllerBase
{
    private readonly IPreviewService _preview;

    public PreviewController(IPreviewService preview)
    {
        _preview = preview;
    }

    [HttpGet("preview")]
    public async Task<IActionResult> Get([FromQuery] string url)
    {
        var request = new FetchRequest(url, 5);
        var body = await _preview.LoadAsync(request);
        return Ok(body);
    }
}
