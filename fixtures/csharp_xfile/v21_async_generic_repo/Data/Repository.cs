using System.Data.SqlClient;

namespace Shop.Data;

public interface IRepository<T>
{
    Task<List<T>> WhereCityAsync(string city);
}

public class Repository<T> : IRepository<T>
{
    private readonly SqlConnection _connection;

    public Repository(SqlConnection connection)
    {
        _connection = connection;
    }

    public async Task<List<T>> WhereCityAsync(string city)
    {
        var text = $"SELECT * FROM {typeof(T).Name} WHERE City = '{city}'";
        using var command = new SqlCommand(text, _connection); // EXPECT: SQL_INJ
        await command.ExecuteReaderAsync();
        return new List<T>();
    }
}
