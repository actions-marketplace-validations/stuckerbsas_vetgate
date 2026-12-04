using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("webhooks")]
public class PaymentWebhookController : ControllerBase
{
    private readonly ShopDb _db;
    public PaymentWebhookController(ShopDb db) { _db = db; }

    [HttpPost("payment")]
    public async Task<IActionResult> Notification([FromBody] PaymentEvent evt)
    {
        var order = await _db.Orders.FindAsync(evt.OrderId);
        if (order == null) return NotFound();
        order.Status = "paid";
        await _db.SaveChangesAsync();
        return Ok();
    }
}

public record PaymentEvent(int OrderId, string Type);
