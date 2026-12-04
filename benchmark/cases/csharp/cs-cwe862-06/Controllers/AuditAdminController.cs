using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Admin.Controllers;

[Authorize(Policy = "AdminOnly")]
[Route("admin/audit")]
public class AuditAdminController : Controller
{
    [HttpGet]
    public IActionResult Index() => View();
}
