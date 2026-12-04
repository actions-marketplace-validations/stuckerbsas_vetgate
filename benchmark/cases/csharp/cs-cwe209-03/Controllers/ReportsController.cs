using Microsoft.AspNetCore.Mvc;

namespace Orders.Controllers;

public class ReportsController : Controller
{
    private readonly IReportBuilder _b;
    public ReportsController(IReportBuilder b) => _b = b;

    [HttpGet]
    public IActionResult Build(int month)
    {
        try
        {
            return Json(_b.Build(month));
        }
        catch (InvalidOperationException problem)
        {
            var text = problem.Message + "\n" + problem.StackTrace;
            return Json(new { ok = false, error = text });
        }
    }
}
