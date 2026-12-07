using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ConvertController : ControllerBase
{
    private readonly IConverter _converter;

    public ConvertController(IConverter converter)
    {
        _converter = converter;
    }

    [HttpPost("convert")]
    public IActionResult Post([FromForm] string source)
    {
        _converter.Convert(source);
        return NoContent();
    }
}
