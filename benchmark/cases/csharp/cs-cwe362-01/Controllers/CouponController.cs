using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers;

public class CouponController : Controller
{
    private readonly ShopDb _db;
    public CouponController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> Redeem(string code)
    {
        var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == code);
        if (coupon == null || coupon.IsUsed) return BadRequest("invalid");
        coupon.IsUsed = true;
        await _db.SaveChangesAsync();
        return Ok(coupon.Discount);
    }
}
