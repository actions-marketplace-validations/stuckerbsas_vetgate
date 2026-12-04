using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Hr.Controllers;

[Authorize]
[ApiController]
public class PayslipsController : ControllerBase
{
    private readonly HrDb _db;
    public PayslipsController(HrDb db) { _db = db; }

    [HttpGet("/payslips/{id}")]
    public IActionResult Download(int id)
    {
        var slip = _db.Payslips.Find(id);
        return slip is null ? NotFound() : File(slip.Pdf, "application/pdf");
    }
}
