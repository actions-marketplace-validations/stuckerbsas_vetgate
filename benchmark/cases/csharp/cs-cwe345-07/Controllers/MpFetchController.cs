using MercadoPago.Client.Payment;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class MpFetchController : Controller
{
    private readonly ShopDb _db;
    public MpFetchController(ShopDb db) => _db = db;

    [HttpPost("/mp/ipn")]
    public async Task<IActionResult> Ipn([FromQuery] long id)
    {
        var payment = await new PaymentClient().GetAsync(id);
        if (payment.Status == "approved")
        {
            var order = await _db.Orders.FindAsync(int.Parse(payment.ExternalReference));
            order!.OrderStatus = OrderStatus.Approved;
            await _db.SaveChangesAsync();
        }
        return Ok();
    }
}
