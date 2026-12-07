using System.Data.SqlClient;

namespace Shop.Services;

public class OrderService : IOrderService
{
    private readonly SqlConnection _db;

    public OrderService(SqlConnection db)
    {
        _db = db;
    }

    public async Task<List<string>> FindByCustomerAsync(string customer)
    {
        var result = new List<string>();
        var sql = "SELECT Id FROM Orders WHERE Customer = '" + customer + "'";
        using var cmd = new SqlCommand(sql, _db); // EXPECT: SQL_INJ
        using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            result.Add(reader.GetString(0));
        }
        return result;
    }
}
