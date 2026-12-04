using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Crm.Controllers;

[Authorize]
public class PagedExportController : Controller
{
    private readonly CrmDb _db;
    public PagedExportController(CrmDb db) => _db = db;

    [HttpGet]
    public IActionResult ExportCustomers(int page = 0)
    {
        var rows = _db.Customers.OrderBy(c => c.Id).Skip(page * 500).Take(500).ToList();
        var sb = new StringBuilder("Id,Name\n");
        foreach (var c in rows) sb.AppendLine($"{c.Id},{c.Name}");
        return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv");
    }
}
