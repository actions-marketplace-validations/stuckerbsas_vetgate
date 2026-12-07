using System.Data.SqlClient;
using Shop.Models;

namespace Shop.Data;

public interface ICatalogRepository
{
    Task<List<string>> PageAsync(PageRequest request);
}

public class CatalogRepository : ICatalogRepository
{
    private readonly SqlConnection _db;

    public CatalogRepository(SqlConnection db)
    {
        _db = db;
    }

    public async Task<List<string>> PageAsync(PageRequest request)
    {
        var offset = request.Page * request.Size;
        var cmd = new SqlCommand($"SELECT Name FROM Products ORDER BY Id OFFSET {offset} ROWS FETCH NEXT {request.Size} ROWS ONLY", _db);
        using var reader = await cmd.ExecuteReaderAsync();
        return new List<string>();
    }
}
