using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Panel.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class AdminReportsController : ControllerBase
{
    [HttpGet("sales")]
    public IActionResult Sales() => Ok(new[] { 1, 2, 3 });
}
