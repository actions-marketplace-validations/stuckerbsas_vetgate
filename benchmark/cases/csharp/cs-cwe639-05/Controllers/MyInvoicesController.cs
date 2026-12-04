using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Billing.Controllers;

[Authorize]
[ApiController]
[Route("api/my-invoices")]
public class MyInvoicesController : ControllerBase
{
    private readonly BillingDb _db;
    public MyInvoicesController(BillingDb db) { _db = db; }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var uid = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var inv = await _db.Invoices.FirstOrDefaultAsync(i => i.Id == id && i.OwnerId == uid);
        return inv == null ? NotFound() : Ok(inv);
    }
}
