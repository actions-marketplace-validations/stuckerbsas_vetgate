using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class QtyOnlyController : Controller
{
    private readonly ShopDb _db;
    public QtyOnlyController(ShopDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Checkout(QtyDto dto)
    {
        var product = await _db.Products.FindAsync(dto.ProductId);
        var order = new Order { ProductId = product!.Id, Quantity = dto.Quantity, Total = product.Price * dto.Quantity };
        _db.Orders.Add(order);
        await _db.SaveChangesAsync();
        return Ok(order.Id);
    }
}

public class QtyDto { public int ProductId { get; set; } public int Quantity { get; set; } }
