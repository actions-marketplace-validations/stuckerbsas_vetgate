using Microsoft.AspNetCore.Mvc;
using Stripe;

namespace Shop.Controllers;

public class StripeHookController : Controller
{
    private readonly ShopDb _db;
    public StripeHookController(ShopDb db) => _db = db;

    [HttpPost("/stripe/webhook")]
    public async Task<IActionResult> Handle()
    {
        var json = await new StreamReader(Request.Body).ReadToEndAsync();
        var evt = EventUtility.ParseEvent(json);
        if (evt.Type == "payment_intent.succeeded")
        {
            var pi = (PaymentIntent)evt.Data.Object;
            var order = _db.Orders.First(o => o.IntentId == pi.Id);
            order.Status = "paid";
            await _db.SaveChangesAsync();
        }
        return Ok();
    }
}
