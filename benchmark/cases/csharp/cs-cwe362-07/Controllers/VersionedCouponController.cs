using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class Coupon
{
    public int Id { get; set; }
    public string Code { get; set; } = "";
    public bool IsUsed { get; set; }
    [Timestamp] public byte[] RowVersion { get; set; } = Array.Empty<byte>();
}

public class VersionedCouponController : Controller
{
    private readonly ShopDb _db;
    public VersionedCouponController(ShopDb db) => _db = db;

    [HttpPost]
    public IActionResult Redeem(string code)
    {
        var c = _db.Coupons.First(x => x.Code == code);
        if (c.IsUsed) return BadRequest();
        c.IsUsed = true;
        _db.SaveChanges();
        return Ok();
    }
}
