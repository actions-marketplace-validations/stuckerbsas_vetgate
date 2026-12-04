using Microsoft.Data.SqlClient;

namespace Billing.Data;

public class InvoiceReader
{
    private readonly string _cs;
    public InvoiceReader(string cs) { _cs = cs; }

    public async Task<decimal> TotalFor(string customer)
    {
        using var conn = new SqlConnection(_cs);
        await conn.OpenAsync();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT SUM(Total) FROM Invoices WHERE CustomerId = @c";
        cmd.Parameters.Add(new SqlParameter("@c", customer));
        var o = await cmd.ExecuteScalarAsync();
        return o is decimal d ? d : 0m;
    }
}
