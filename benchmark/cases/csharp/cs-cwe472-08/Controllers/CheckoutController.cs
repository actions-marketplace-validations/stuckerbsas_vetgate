using MercadoPago.Client.Preference;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api.Controllers;

public record CheckoutDto(string Title, decimal Price, int Quantity);

[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CheckoutDto dto)
    {
        var item = new PreferenceItemRequest { Title = dto.Title, Quantity = dto.Quantity, UnitPrice = dto.Price };
        var request = new PreferenceRequest { Items = new List<PreferenceItemRequest> { item } };
        var client = new PreferenceClient();
        var pref = await client.CreateAsync(request);
        return Ok(new { pref.InitPoint });
    }
}
