using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Data;

namespace Shop.Controllers;

public class TxCouponController : Controller
{
    private readonly ShopDb _db;
    public TxCouponController(ShopDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Redeem(string code)
    {
        await using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == code);
        if (coupon == null || coupon.IsUsed) return BadRequest();
        coupon.IsUsed = true;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        return Ok();
    }
}
