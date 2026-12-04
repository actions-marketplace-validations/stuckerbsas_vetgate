using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers;

[ApiController]
[Route("api/orders")]
public class OrderController : ControllerBase
{
    private readonly ShopDb _db;
    public OrderController(ShopDb db) { _db = db; }

    [HttpPost("place")]
    public async Task<IActionResult> PlaceOrder(OrderDto dto)
    {
        var product = await _db.Products.FirstAsync(p => p.Id == dto.ProductId);
        var order = new Order
        {
            ProductId = product.Id,
            UserId = dto.UserId,
            Total = dto.Total
        };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync();
        return Ok(order.Id);
    }
}
