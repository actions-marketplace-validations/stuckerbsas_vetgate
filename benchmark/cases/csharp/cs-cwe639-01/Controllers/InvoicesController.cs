using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Billing.Controllers;

[Authorize]
[ApiController]
[Route("api/invoices")]
public class InvoicesController : ControllerBase
{
    private readonly BillingDb _db;
    public InvoicesController(BillingDb db) { _db = db; }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var inv = await _db.Invoices.FindAsync(id);
        return inv == null ? NotFound() : Ok(inv);
    }
}
