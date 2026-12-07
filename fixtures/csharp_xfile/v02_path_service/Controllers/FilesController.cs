using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class FilesController : ControllerBase
{
    private readonly IFileStore _store;

    public FilesController(IFileStore store)
    {
        _store = store;
    }

    [HttpGet("files")]
    public IActionResult Get([FromQuery] string name)
    {
        var text = _store.Read(name);
        return Ok(text);
    }
}
