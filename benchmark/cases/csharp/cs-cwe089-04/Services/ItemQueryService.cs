using Microsoft.EntityFrameworkCore;

namespace Inventory.Services;

public class ItemQueryService
{
    private readonly InventoryDbContext _db;

    public ItemQueryService(InventoryDbContext db)
    {
        _db = db;
    }

    public Task<List<Item>> GetSorted(string orderBy)
    {
        var sql = "SELECT * FROM Items WHERE Active = 1 ORDER BY " + orderBy;
        return _db.Items.FromSqlRaw(sql).ToListAsync();
    }

    public int CountActive()
    {
        return _db.Items.Count(i => i.Active);
    }
}
