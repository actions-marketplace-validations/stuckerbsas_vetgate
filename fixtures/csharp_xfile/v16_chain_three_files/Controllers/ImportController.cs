using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ImportController : ControllerBase
{
    private readonly ImportService _import;

    public ImportController(ImportService import)
    {
        _import = import;
    }

    [HttpPost("import")]
    public IActionResult Post([FromForm] string archive)
    {
        _import.Run(archive);
        return Accepted();
    }
}
