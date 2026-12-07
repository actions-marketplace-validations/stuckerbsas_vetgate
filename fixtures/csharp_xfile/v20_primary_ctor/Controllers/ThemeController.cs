using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ThemeController(IThemeStore themes) : ControllerBase
{
    [HttpGet("theme")]
    public IActionResult Get([FromQuery] string name)
    {
        return Ok(themes.ReadCss(name));
    }
}
