using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public abstract class DocumentControllerBase : ControllerBase
{
    protected string ReportRoot => "/srv/reports";

    protected IActionResult Serve(string name)
    {
        var bytes = System.IO.File.ReadAllBytes(Path.Combine(ReportRoot, name)); // EXPECT: PATH_TRAVERSAL
        return File(bytes, "application/pdf");
    }
}
