using System.Data.SqlClient;
using MediatR;

namespace Shop.Queries;

public class GetOrderHandler : IRequestHandler<GetOrderQuery, string>
{
    private readonly SqlConnection _db;

    public GetOrderHandler(SqlConnection db)
    {
        _db = db;
    }

    public async Task<string> Handle(GetOrderQuery request, CancellationToken cancellationToken)
    {
        var cmd = new SqlCommand($"SELECT Total FROM Orders WHERE Id = {request.Id}", _db);
        return (await cmd.ExecuteScalarAsync())?.ToString() ?? "";
    }
}
