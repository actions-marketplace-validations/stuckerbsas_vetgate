using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Hr.Controllers;

[ApiController]
[Route("api/payroll")]
public class PayrollController : ControllerBase
{
    [Authorize]
    [HttpGet("summary")]
    public IActionResult Summary() => Ok(new { total = 10 });

    [HttpPost("adjust")]
    public IActionResult Adjust([FromBody] AdjustDto dto)
    {
        return Accepted(dto);
    }
}

public record AdjustDto(int EmployeeId, decimal Delta);
