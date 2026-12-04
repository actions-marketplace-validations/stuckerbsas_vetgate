using Microsoft.AspNetCore.Mvc;
using Stripe;

namespace Shop.Controllers;

public class VerifiedStripeHookController : Controller
{
    private readonly ShopDb _db;
    private readonly string _secret;
    public VerifiedStripeHookController(ShopDb db, IConfiguration cfg) { _db = db; _secret = cfg["Stripe:WebhookSecret"]!; }

    [HttpPost("/stripe/verified")]
    public async Task<IActionResult> Handle()
    {
        var json = await new StreamReader(Request.Body).ReadToEndAsync();
        var evt = EventUtility.ConstructEvent(json, Request.Headers["Stripe-Signature"], _secret);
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
