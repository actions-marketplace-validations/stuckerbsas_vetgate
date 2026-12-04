using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

public class AssetsController : Controller
{
    [HttpGet]
    public IActionResult Get(string kind, string id)
    {
        string file;
        switch (kind)
        {
            case "logo": file = "assets/logo.png"; break;
            case "terms": file = "assets/terms.pdf"; break;
            default: return NotFound();
        }
        var bytes = System.IO.File.ReadAllBytes(file);
        if (Guid.TryParse(id, out var g))
            System.IO.File.AppendAllText($"audit/{g}.log", "read\n");
        return File(bytes, "application/octet-stream");
    }
}
