using MercadoPago.Client.Preference;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api.Controllers;

public record CheckoutDto(Guid ProductId, int Quantity);

[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    private readonly ShopDb _db;
    public CheckoutController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CheckoutDto dto)
    {
        var product = await _db.Products.FindAsync(dto.ProductId);
        if (product == null) return NotFound();
        var item = new PreferenceItemRequest { Title = product.Name, Quantity = dto.Quantity, UnitPrice = product.Price };
        var request = new PreferenceRequest { Items = new List<PreferenceItemRequest> { item } };
        var pref = await new PreferenceClient().CreateAsync(request);
        return Ok(new { pref.InitPoint });
    }
}
