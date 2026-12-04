using Microsoft.EntityFrameworkCore;

namespace Shop.Api.Services;

public class CouponService
{
    private readonly ShopDb _db;
    public CouponService(ShopDb db) { _db = db; }

    public async Task<decimal> ApplyAsync(string code, Guid userId)
    {
        var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == code);
        if (coupon == null || coupon.IsUsed) throw new InvalidOperationException("Invalid coupon");
        var rows = await _db.Coupons.Where(c => c.Id == coupon.Id && !c.IsUsed)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.IsUsed, true));
        if (rows == 0) throw new InvalidOperationException("Already redeemed");
        return coupon.Discount;
    }
}
