using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Orders.Controllers;

[ApiController]
public class SafeOrdersController : ControllerBase
{
    private readonly IOrderService _svc;
    private readonly ILogger<SafeOrdersController> _log;
    public SafeOrdersController(IOrderService svc, ILogger<SafeOrdersController> log) { _svc = svc; _log = log; }

    [HttpPost("/safe/orders")]
    public async Task<IActionResult> Create(OrderDto dto)
    {
        try
        {
            return Ok(await _svc.Create(dto));
        }
        catch (Exception ex)
        {
            var correlation = Guid.NewGuid();
            _log.LogError(ex, "Order failed {Correlation}", correlation);
            return StatusCode(500, new { error = "Unexpected error", correlation });
        }
    }
}
