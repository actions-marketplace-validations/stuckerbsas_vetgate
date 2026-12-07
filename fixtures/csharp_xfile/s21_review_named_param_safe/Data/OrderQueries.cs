using System.Data.SqlClient;

namespace Shop.Data;

public record SortSpec(string Column)
{
    private static readonly Dictionary<string, string> Columns = new()
    {
        ["created"] = "CreatedAt",
        ["total"] = "TotalAmount"
    };

    public static SortSpec From(string? key)
    {
        return new SortSpec(key is not null && Columns.TryGetValue(key, out var column) ? column : "CreatedAt");
    }
}

public interface IOrderQueries
{
    Task<List<string>> ListAsync(string? term, SortSpec order);
}

public class OrderQueries : IOrderQueries
{
    private readonly SqlConnection _db;

    public OrderQueries(SqlConnection db)
    {
        _db = db;
    }

    public async Task<List<string>> ListAsync(string? term, SortSpec order)
    {
        var cmd = new SqlCommand($"SELECT Number FROM Orders WHERE Number LIKE @term ORDER BY {order.Column}", _db);
        cmd.Parameters.AddWithValue("@term", "%" + term + "%");
        using var reader = await cmd.ExecuteReaderAsync();
        return new List<string>();
    }
}
