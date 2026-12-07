using System.Data.SqlClient;

namespace Shop.Data;

public interface IOrderRepository
{
    Task<string?> FindAsync(string id);
}

public class OrderRepository : IOrderRepository
{
    private readonly SqlConnection _db;

    public OrderRepository(SqlConnection db)
    {
        _db = db;
    }

    public async Task<string?> FindAsync(string id)
    {
        var cmd = new SqlCommand("SELECT Total FROM Orders WHERE Id = " + id, _db);
        return (await cmd.ExecuteScalarAsync())?.ToString();
    }
}
