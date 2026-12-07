using System.Data.SqlClient;

namespace Shop.Data;

public interface IListingRepository
{
    Task<List<string>> PageAsync(string orderBy);
}

public class ListingRepository : IListingRepository
{
    private readonly SqlConnection _db;

    public ListingRepository(SqlConnection db)
    {
        _db = db;
    }

    public async Task<List<string>> PageAsync(string orderBy)
    {
        var cmd = new SqlCommand("SELECT Name FROM Products ORDER BY " + orderBy, _db);
        using var reader = await cmd.ExecuteReaderAsync();
        return new List<string>();
    }
}
