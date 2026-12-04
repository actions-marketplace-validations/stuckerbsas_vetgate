using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class VerifiedOrderController : Controller
{
    private readonly ShopDb _db;
    private readonly IPricing _pricing;
    public VerifiedOrderController(ShopDb db, IPricing pricing) { _db = db; _pricing = pricing; }

    [HttpPost]
    public async Task<IActionResult> Place(OrderDto dto)
    {
        var serverTotal = await _pricing.Compute(dto.ProductId, dto.Qty);
        if (dto.Total != serverTotal) return BadRequest("price mismatch");
        _db.Orders.Add(new Order { ProductId = dto.ProductId, Total = serverTotal });
        await _db.SaveChangesAsync();
        return Ok();
    }
}
