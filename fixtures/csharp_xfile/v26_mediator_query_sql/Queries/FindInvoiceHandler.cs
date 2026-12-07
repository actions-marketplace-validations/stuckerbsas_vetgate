using System.Data.SqlClient;
using MediatR;

namespace Shop.Queries;

public class FindInvoiceHandler : IRequestHandler<FindInvoiceQuery, string>
{
    private readonly SqlConnection _db;

    public FindInvoiceHandler(SqlConnection db)
    {
        _db = db;
    }

    public async Task<string> Handle(FindInvoiceQuery request, CancellationToken cancellationToken)
    {
        var cmd = new SqlCommand("SELECT Total FROM Invoices WHERE Number = '" + request.Number + "'", _db); // EXPECT: SQL_INJ
        return (await cmd.ExecuteScalarAsync())?.ToString() ?? "";
    }
}
