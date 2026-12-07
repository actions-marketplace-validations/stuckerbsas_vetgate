using Microsoft.EntityFrameworkCore;

namespace Shop.Data;

public class ProductRepository : IProductRepository
{
    private readonly ShopContext _db;

    public ProductRepository(ShopContext db)
    {
        _db = db;
    }

    public async Task<List<Product>> SearchAsync(string term)
    {
        return await _db.Products
            .FromSqlRaw("SELECT * FROM Products WHERE Name LIKE '%" + term + "%'") // EXPECT: SQL_INJ
            .ToListAsync();
    }
}
