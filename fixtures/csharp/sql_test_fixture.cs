using System;
using System.Data;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace VetGate.Fixtures
{
    public sealed class TestDbContext : DbContext
    {
        public DbSet<UserRow> Users => Set<UserRow>();
    }

    public sealed class UserRow
    {
        public Guid Id { get; set; }
        public string Name { get; set; } = string.Empty;
    }

    [ApiController]
    [Route("api/test-sql")]
    public sealed class SqlVariantsController : ControllerBase
    {
        private readonly TestDbContext _db;
        private readonly string _connStr;

        public SqlVariantsController(TestDbContext db, string connStr)
        {
            _db = db;
            _connStr = connStr;
        }

        // 1. VULNERABLE: Direct string interpolation inside ExecuteSqlRawAsync with user input
        [HttpGet("vuln-interp-direct")]
        public async Task<int> VulnInterpDirect([FromQuery] string search)
        {
            return await _db.Database.ExecuteSqlRawAsync( // EXPECT: SQL_INJ
                $"SELECT * FROM users WHERE name LIKE '%{search}%'");
        }

        // 2. VULNERABLE: Interpolated SQL stored in local variable before ExecuteSqlRawAsync
        [HttpGet("vuln-interp-var")]
        public async Task<int> VulnInterpVar([FromQuery] string column, [FromQuery] string val)
        {
            var sql = $"DELETE FROM users WHERE {column} = '{val}'";
            return await _db.Database.ExecuteSqlRawAsync(sql); // EXPECT: SQL_INJ
        }

        // 3. VULNERABLE: String concatenation (+) in CommandText with request input
        [HttpGet("vuln-concat-cmdtext")]
        public async Task<string?> VulnConcatCmdText([FromQuery] string filter)
        {
            await using var conn = new SqlConnection(_connStr);
            await conn.OpenAsync();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT Name FROM Users WHERE Name = '" + filter + "'"; // EXPECT: SQL_INJ
            var result = await cmd.ExecuteScalarAsync();
            return result?.ToString();
        }

        // 4. VULNERABLE: StringBuilder building raw SQL with unvalidated input
        [HttpGet("vuln-stringbuilder")]
        public async Task<int> VulnStringBuilder([FromQuery] string orderBy, [FromQuery] string term)
        {
            var sb = new StringBuilder("SELECT * FROM users WHERE 1=1");
            sb.Append($" AND name LIKE '%{term}%'");
            sb.Append(" ORDER BY " + orderBy);
            return await _db.Database.ExecuteSqlRawAsync(sb.ToString()); // EXPECT: SQL_INJ
        }

        // 5. VULNERABLE: FromSqlRaw with interpolated string
        [HttpGet("vuln-fromsqlraw-interp")]
        public async Task<int> VulnFromSqlRawInterp([FromQuery] string tenantSlug)
        {
            var rows = await _db.Users
                .FromSqlRaw($"SELECT * FROM users WHERE tenant_slug = '{tenantSlug}'") // EXPECT: SQL_INJ
                .ToListAsync();
            return rows.Count;
        }

        // 6. SAFE: Static literal SQL without variables
        [HttpGet("safe-static-sql")]
        public async Task<int> SafeStaticSql()
        {
            return await _db.Database.ExecuteSqlRawAsync(
                "SELECT set_config('app.is_admin', 'true', true)");
        }

        // 7. SAFE: Positional parameters {0}, {1} with EF Core ExecuteSqlRawAsync
        [HttpGet("safe-positional-params")]
        public async Task<int> SafePositionalParams([FromQuery] Guid orgId, [FromQuery] string name)
        {
            return await _db.Database.ExecuteSqlRawAsync(
                "UPDATE users SET name = {1} WHERE organization_id = {0}",
                orgId, name);
        }

        // 8. SAFE: ExecuteSqlInterpolatedAsync (parameterized by EF Core)
        [HttpGet("safe-executesql-interpolated")]
        public async Task<int> SafeExecuteSqlInterpolated([FromQuery] Guid orgId, [FromQuery] string name)
        {
            return await _db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE users SET name = {name} WHERE organization_id = {orgId}");
        }

        // 9. SAFE: NpgsqlParameter explicit binding
        [HttpGet("safe-npgsql-param")]
        public async Task<string?> SafeNpgsqlParam([FromQuery] Guid orgId, [FromQuery] string actor)
        {
            await using var conn = new NpgsqlConnection(_connStr);
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT name FROM audit_log WHERE org_id = @org AND actor = @actor";
            cmd.Parameters.Add(new NpgsqlParameter("org", NpgsqlDbType.Uuid) { Value = orgId });
            cmd.Parameters.Add(new NpgsqlParameter("actor", NpgsqlDbType.Text) { Value = actor });
            var res = await cmd.ExecuteScalarAsync();
            return res?.ToString();
        }

        // 10. SAFE/EDGE: Session SET interpolating only a typed Guid
        [HttpGet("safe-guid-set")]
        public async Task<int> SafeGuidSet([FromQuery] Guid orgId)
        {
            return await _db.Database.ExecuteSqlRawAsync(
                $"SET app.organization_id = '{orgId}';");
        }

        // 11. TRICKY/EDGE: Parameterized query (@id) PLUS string concatenation in ORDER BY
        [HttpGet("edge-param-plus-orderby")]
        public async Task<string?> EdgeParamPlusOrderBy([FromQuery] Guid orgId, [FromQuery] string sortCol)
        {
            await using var conn = new SqlConnection(_connStr);
            await conn.OpenAsync();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT TOP 1 Name FROM Users WHERE OrgId = @orgId ORDER BY " + sortCol; // EXPECT: SQL_INJ
            cmd.Parameters.Add(new SqlParameter("@orgId", SqlDbType.UniqueIdentifier) { Value = orgId });
            var res = await cmd.ExecuteScalarAsync();
            return res?.ToString();
        }

        // 12. TRICKY/EDGE: String interpolation used for logging, NOT SQL
        [HttpGet("edge-log-only")]
        public async Task<int> EdgeLogOnly([FromQuery] string userInput)
        {
            var msg = $"Processing request for {userInput}";
            Console.WriteLine(msg);
            return await _db.Database.ExecuteSqlRawAsync("SELECT 1");
        }

        // 13. SAFE: multi-line concatenation of literals only
        [HttpGet("safe-multiline-literals")]
        public async Task<int> SafeMultilineLiterals()
        {
            return await _db.Database.ExecuteSqlRawAsync("UPDATE users SET name = name " +
                "WHERE 1 = 0");
        }

        // 14. SAFE: constant local CTE prefix + literal suffix with positional params
        [HttpGet("safe-const-local")]
        public async Task<int> SafeConstLocal([FromQuery] Guid orgId)
        {
            var cte = @"WITH t AS (SELECT id FROM users WHERE organization_id = {0})";
            return await _db.Database.SqlQueryRaw<int>(cte + @" SELECT count(*) FROM t", orgId).FirstAsync();
        }

        // 15. VULNERABLE: constant prefix + request value in SqlQueryRaw
        [HttpGet("vuln-sqlqueryraw")]
        public async Task<int> VulnSqlQueryRaw([FromQuery] string table)
        {
            var cte = @"WITH t AS (SELECT 1 AS id)";
            return await _db.Database.SqlQueryRaw<int>(cte + " SELECT count(*) FROM " + table).FirstAsync(); // EXPECT: SQL_INJ
        }
    }
}
// FIXTURE-RULES: SQL_INJ
