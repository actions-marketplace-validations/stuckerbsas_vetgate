using Microsoft.AspNetCore.Mvc;

namespace Hr.Controllers;

public class TimesheetController : Controller
{
    private readonly ITimesheetService _svc;
    public TimesheetController(ITimesheetService svc) => _svc = svc;

    [HttpPost]
    public async Task<IActionResult> Submit(TimesheetModel model)
    {
        if (!ModelState.IsValid) return View(model);
        await _svc.Save(model);
        return RedirectToAction("Index");
    }

    [HttpGet]
    public IActionResult Index() => View();
}
