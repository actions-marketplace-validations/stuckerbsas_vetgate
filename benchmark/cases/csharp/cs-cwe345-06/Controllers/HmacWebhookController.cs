using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class HmacWebhookController : Controller
{
    private readonly ShopDb _db;
    private readonly byte[] _key;
    public HmacWebhookController(ShopDb db, IConfiguration cfg) { _db = db; _key = Encoding.UTF8.GetBytes(cfg["Pay:Secret"]!); }

    [HttpPost("/pay/webhook")]
    public async Task<IActionResult> Hook()
    {
        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms);
        var sig = Request.Headers["x-signature"].ToString();
        var expected = Convert.ToHexString(HMACSHA256.HashData(_key, ms.ToArray()));
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(sig), Encoding.ASCII.GetBytes(expected)))
            return Unauthorized();
        var evt = System.Text.Json.JsonSerializer.Deserialize<PaymentEvent>(ms.ToArray())!;
        var order = await _db.Orders.FindAsync(evt.OrderId);
        order!.Status = "paid";
        await _db.SaveChangesAsync();
        return Ok();
    }
}
