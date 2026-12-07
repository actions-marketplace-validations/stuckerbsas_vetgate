using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _orders;

    public OrdersController(IOrderService orders)
    {
        _orders = orders;
    }

    [HttpGet("find")]
    public async Task<IActionResult> Find([FromQuery] string customer)
    {
        var rows = await _orders.FindByCustomerAsync(customer);
        return Ok(rows);
    }
}
