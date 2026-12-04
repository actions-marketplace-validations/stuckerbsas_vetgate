using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Crm.Controllers;

[Authorize(Roles = "Admin")]
public class AdminExportController : Controller
{
    private readonly CrmDb _db;
    public AdminExportController(CrmDb db) => _db = db;

    [HttpGet]
    public IActionResult ExportAll() => Json(_db.Customers.ToList());
}
