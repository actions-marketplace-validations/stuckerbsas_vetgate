using Microsoft.AspNetCore.Mvc;
using Stripe.Checkout;

namespace Shop.Controllers;

[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    [HttpPost]
    public IActionResult CreateSession([FromBody] CartDto dto)
    {
        var options = new SessionCreateOptions
        {
            Mode = "payment",
            LineItems = dto.Items.Select(i => new SessionLineItemOptions
            {
                Quantity = i.Qty,
                PriceData = new SessionLineItemPriceDataOptions
                {
                    Currency = "usd",
                    UnitAmount = i.Price,
                    ProductData = new SessionLineItemPriceDataProductDataOptions { Name = i.Name }
                }
            }).ToList(),
            SuccessUrl = "https://shop.example.com/ok"
        };
        var s = new SessionService().Create(options);
        return Ok(new { s.Url });
    }
}

public record CartDto(List<CartItem> Items);
public record CartItem(string Name, long Price, long Qty);
