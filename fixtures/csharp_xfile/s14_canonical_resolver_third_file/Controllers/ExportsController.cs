using Microsoft.AspNetCore.Mvc;
using Shop.Storage;

namespace Shop.Controllers;

[ApiController]
public class ExportsController : ControllerBase
{
    private readonly SafeLocations _locations;

    public ExportsController(SafeLocations locations)
    {
        _locations = locations;
    }

    [HttpGet("exports")]
    public IActionResult Get([FromQuery] string name)
    {
        var path = _locations.Resolve(name);
        return PhysicalFile(path, "text/csv");
    }
}
