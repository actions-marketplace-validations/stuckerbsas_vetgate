using Microsoft.EntityFrameworkCore;

namespace Shop.Services;

public class PromoService
{
    private readonly ShopDb _db;
    public PromoService(ShopDb db) => _db = db;

    public async Task<decimal> Apply(string code)
    {
        var promo = await _db.Promos.SingleAsync(p => p.Code == code);
        if (promo.UsedCount >= promo.MaxUses) throw new InvalidOperationException("exhausted");
        promo.UsedCount++;
        await _db.SaveChangesAsync();
        return promo.Percent;
    }
}
