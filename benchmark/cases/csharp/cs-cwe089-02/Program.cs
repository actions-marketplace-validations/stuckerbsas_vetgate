using Microsoft.Data.SqlClient;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var cs = builder.Configuration.GetConnectionString("Default");

app.MapGet("/orders", async (HttpRequest request) =>
{
    var customer = request.Query["customer"].ToString();
    await using var conn = new SqlConnection(cs);
    await conn.OpenAsync();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Total FROM Orders WHERE CustomerId = '" + customer + "'";
    var rows = new List<object>();
    using var rd = await cmd.ExecuteReaderAsync();
    while (await rd.ReadAsync()) rows.Add(new { Id = rd.GetInt32(0), Total = rd.GetDecimal(1) });
    return Results.Ok(rows);
});

app.Run();
