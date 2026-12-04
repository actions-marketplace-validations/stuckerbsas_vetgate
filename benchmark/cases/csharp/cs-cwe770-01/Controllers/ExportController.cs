using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Crm.Controllers;

[Authorize]
public class ExportController : Controller
{
    private readonly CrmDb _db;
    public ExportController(CrmDb db) => _db = db;

    [HttpGet]
    public IActionResult ExportCustomers()
    {
        var all = _db.Customers.ToList();
        var sb = new StringBuilder("Id,Name,Email\n");
        foreach (var c in all) sb.AppendLine($"{c.Id},{c.Name},{c.Email}");
        return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv", "customers.csv");
    }
}
