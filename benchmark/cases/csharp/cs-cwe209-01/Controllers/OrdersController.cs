using Microsoft.AspNetCore.Mvc;

namespace Orders.Controllers;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _svc;
    public OrdersController(IOrderService svc) { _svc = svc; }

    [HttpPost]
    public async Task<IActionResult> Create(OrderDto dto)
    {
        try
        {
            var id = await _svc.Create(dto);
            return Ok(id);
        }
        catch (Exception ex)
        {
            return StatusCode(500, ex.ToString());
        }
    }
}
