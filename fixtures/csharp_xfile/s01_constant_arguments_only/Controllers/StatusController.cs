using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class StatusController : ControllerBase
{
    private readonly IFileStore _store;

    public StatusController(IFileStore store)
    {
        _store = store;
    }

    [HttpGet("status")]
    public IActionResult Get([FromQuery] string verbose)
    {
        var text = _store.Read("status.txt");
        return Ok(verbose == "1" ? text : "ok");
    }
}
