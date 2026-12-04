using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stripe.Checkout;

namespace Shop.Controllers;

[ApiController]
[Route("api/checkout2")]
public class ServerPricedCheckoutController : ControllerBase
{
    private readonly ShopDb _db;
    public ServerPricedCheckoutController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> CreateSession([FromBody] CartIdsDto dto)
    {
        var lines = new List<SessionLineItemOptions>();
        foreach (var item in dto.Items)
        {
            var p = await _db.Products.FindAsync(item.ProductId);
            if (p is null) return BadRequest();
            lines.Add(new SessionLineItemOptions
            {
                Quantity = item.Qty,
                PriceData = new SessionLineItemPriceDataOptions { Currency = "usd", UnitAmount = p.PriceCents }
            });
        }
        var s = new SessionService().Create(new SessionCreateOptions { Mode = "payment", LineItems = lines });
        return Ok(new { s.Url });
    }
}

public record CartIdsDto(List<LineDto> Items);
public record LineDto(int ProductId, long Qty);
