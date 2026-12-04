using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

public class ImportController : Controller
{
    private static string Store(IFormFile f, string folder)
    {
        var p = Path.Combine(folder, f.FileName);
        using var o = new FileStream(p, FileMode.Create);
        f.CopyTo(o);
        return p;
    }

    [HttpPost]
    public IActionResult Csv(IFormFile data)
    {
        var saved = Store(data, "wwwroot/uploads");
        return Content(saved);
    }
}
