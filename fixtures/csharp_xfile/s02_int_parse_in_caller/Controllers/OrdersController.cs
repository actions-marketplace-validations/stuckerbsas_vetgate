using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class OrdersController : ControllerBase
{
    private readonly IOrderRepository _orders;

    public OrdersController(IOrderRepository orders)
    {
        _orders = orders;
    }

    [HttpGet("orders/one")]
    public async Task<IActionResult> Get([FromQuery] string id)
    {
        var number = int.Parse(id);
        var row = await _orders.FindAsync(number.ToString());
        return Ok(row);
    }
}
