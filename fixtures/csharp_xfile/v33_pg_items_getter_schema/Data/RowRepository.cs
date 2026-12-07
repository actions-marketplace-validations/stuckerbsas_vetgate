using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Npgsql;
using App.Middleware;

namespace App.Data
{
    public class RowRepository
    {
        private readonly NpgsqlDataSource _ds;
        private readonly IHttpContextAccessor _accessor;

        public RowRepository(NpgsqlDataSource ds, IHttpContextAccessor accessor) { _ds = ds; _accessor = accessor; }

        private string Schema => _accessor.HttpContext?.Items[SchemaMiddleware.Key] as string ?? "public";

        public async Task<object?> CountAsync()
        {
            await using var cmd = _ds.CreateCommand($"SELECT count(*) FROM {Schema}.rows"); // EXPECT: SQL_INJ
            return await cmd.ExecuteScalarAsync();
        }
    }
}
