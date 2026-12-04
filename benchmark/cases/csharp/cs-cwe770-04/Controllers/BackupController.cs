using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Crm.Controllers;

[Authorize]
public class BackupController : Controller
{
    private readonly CrmDb _db;
    public BackupController(CrmDb db) => _db = db;

    [HttpGet]
    public IActionResult DumpInvoices()
    {
        var rows = _db.Invoices.Select(i => new { i.Id, i.Total, i.CustomerId }).ToList();
        return Json(rows);
    }
}
