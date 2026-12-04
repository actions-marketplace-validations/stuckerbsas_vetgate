using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class GiftController : Controller
{
    private readonly ShopDb _db;
    public GiftController(ShopDb db) => _db = db;

    [HttpPost]
    public IActionResult Use(string code, int userId)
    {
        var coupon = _db.Coupons.First(c => c.Code == code);
        if (coupon.UsedCount >= coupon.Limit) return BadRequest();
        coupon.UsedCount += 1;
        _db.SaveChanges();
        return Ok();
    }
}
