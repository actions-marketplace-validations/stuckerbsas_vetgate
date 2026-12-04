using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Shop.Controllers;

public class AtomicCouponController : Controller
{
    private readonly ShopDb _db;
    public AtomicCouponController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> Redeem(string code)
    {
        var rows = await _db.Coupons.Where(c => c.Code == code && !c.IsUsed)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.IsUsed, true));
        return rows == 1 ? Ok() : BadRequest();
    }
}
