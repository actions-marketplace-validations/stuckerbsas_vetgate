using MercadoPago.Client.Payment;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api.Controllers;

public record MpNotification(Guid OrderId, long PaymentId);

[ApiController]
[Route("api/mercadopago/webhook")]
public class PaymentWebhookController : ControllerBase
{
    private readonly ShopDb _db;
    public PaymentWebhookController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> Notify([FromBody] MpNotification body)
    {
        var payment = await new PaymentClient().GetAsync(body.PaymentId);
        if (payment.Status != "approved") return Ok();
        var order = await _db.Orders.FindAsync(body.OrderId);
        if (order == null) return NotFound();
        order.Status = OrderStatus.Paid;
        await _db.SaveChangesAsync();
        return Ok();
    }
}
