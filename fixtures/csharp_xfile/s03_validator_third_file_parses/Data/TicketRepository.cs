using System.Data.SqlClient;

namespace Shop.Data;

public interface ITicketRepository
{
    Task<string?> LoadAsync(string id);
}

public class TicketRepository : ITicketRepository
{
    private readonly SqlConnection _db;

    public TicketRepository(SqlConnection db)
    {
        _db = db;
    }

    public async Task<string?> LoadAsync(string id)
    {
        var sql = $"SELECT Title FROM Tickets WHERE Id = {id}";
        var cmd = new SqlCommand(sql, _db);
        return (await cmd.ExecuteScalarAsync())?.ToString();
    }
}
