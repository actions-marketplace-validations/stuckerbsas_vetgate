using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Crm.Controllers;

[Authorize]
[ApiController]
public class DumpController : ControllerBase
{
    private readonly CrmDb _db;
    public DumpController(CrmDb db) { _db = db; }

    [HttpGet("/api/orders/download")]
    public async Task<IActionResult> Download()
    {
        Response.Headers["Content-Disposition"] = "attachment; filename=orders.json";
        var orders = await _db.Orders.Include(o => o.Lines).ToListAsync();
        return Ok(orders);
    }
}
