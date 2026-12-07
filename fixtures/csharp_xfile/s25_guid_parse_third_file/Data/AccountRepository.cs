using System.Data.SqlClient;

namespace Shop.Data;

public class AccountRepository
{
    private readonly SqlConnection _db = new();

    public void Delete(string accountId)
    {
        var cmd = new SqlCommand("DELETE FROM Accounts WHERE Id = '" + accountId + "'", _db);
        cmd.ExecuteNonQuery();
    }
}
