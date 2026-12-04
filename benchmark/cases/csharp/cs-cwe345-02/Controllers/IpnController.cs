using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class IpnController : Controller
{
    private readonly ShopDb _db;
    public IpnController(ShopDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Ipn()
    {
        var orderId = int.Parse(Request.Form["custom"]);
        var status = Request.Form["payment_status"];
        var order = await _db.Orders.FindAsync(orderId);
        if (status == "Completed")
        {
            order!.IsPaid = true;
            await _db.SaveChangesAsync();
        }
        return Ok();
    }
}
