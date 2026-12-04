using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Panel.Controllers;

[Authorize]
[Route("admin/settings")]
public class SettingsController : Controller
{
    [HttpGet]
    public IActionResult Index() => View();

    [HttpPost]
    public IActionResult Save(SettingsModel m) => Ok();
}
