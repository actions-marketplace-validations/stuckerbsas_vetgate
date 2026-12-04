// FIXTURE-RULES: PATH_TRAVERSAL
using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/path-prefix")]
public sealed class PathPrefixController : ControllerBase
{
    private const string BaseDir = @"C:\data\exports";

    [HttpGet("weak")]
    public IActionResult Weak([FromQuery] string name)
    {
        if (!name.StartsWith("../"))  // a literal-prefix check does not stop "a/../../x" or "C:\"
        {
            return Content(System.IO.File.ReadAllText(name)); // EXPECT: PATH_TRAVERSAL
        }
        return BadRequest();
    }

    [HttpGet("ok")]
    public IActionResult Ok([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(BaseDir, name));
        if (!full.StartsWith(BaseDir)) return BadRequest();
        return Content(System.IO.File.ReadAllText(full));
    }
}
