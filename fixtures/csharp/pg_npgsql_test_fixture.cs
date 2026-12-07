// FIXTURE-RULES: SQL_INJ
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace VetGate.Fixtures.Pg
{
    public class SearchCriteria
    {
        public string Title { get; set; } = "";
        public int Year { get; set; }

        public string ToSql()
        {
            var where = new List<string> { "published = true" };
            where.Add($"title ILIKE '%{Title}%'");
            return "SELECT isbn FROM books WHERE " + string.Join(" AND ", where) + " LIMIT 40";
        }
    }

    internal class ClauseBuilder
    {
        private readonly StringBuilder _sb = new("SELECT id FROM documents WHERE archived = false");

        public ClauseBuilder Meta(string key)
        {
            _sb.Append(" AND metadata ->> '" + key + "' IS NOT NULL");
            return this;
        }

        public string Sql => _sb.ToString();
    }

    internal class SafeClauseBuilder
    {
        private readonly StringBuilder _sb = new("SELECT id FROM documents WHERE archived = false");

        public SafeClauseBuilder Owner(string owner)
        {
            _sb.Append(" AND owner = @owner");
            return this;
        }

        public string Sql => _sb.ToString();
    }

    [ApiController]
    [Route("api/pg")]
    public class PgController : ControllerBase
    {
        private readonly NpgsqlDataSource _ds;
        private readonly IHttpContextAccessor _accessor;

        public PgController(NpgsqlDataSource ds, IHttpContextAccessor accessor)
        {
            _ds = ds;
            _accessor = accessor;
        }

        private string Schema => _accessor.HttpContext?.Request.Headers["X-Schema"].ToString() ?? "public";

        private string CurrentTenant() => User.FindFirst("tenant_slug")?.Value ?? "public";

        [HttpPost("batch/{carrier}")]
        public async Task Batch(string carrier)
        {
            await using var batch = _ds.CreateBatch();
            batch.BatchCommands.Add(new NpgsqlBatchCommand("DELETE FROM runs WHERE carrier = '" + carrier + "'")); // EXPECT: SQL_INJ
            batch.BatchCommands.Add(new NpgsqlBatchCommand("DELETE FROM runs WHERE carrier = @c"));
            await batch.ExecuteNonQueryAsync();
        }

        [HttpGet("sort")]
        public async Task<IActionResult> Sorted([FromQuery] string column)
        {
            await using var cmd = _ds.CreateCommand($"SELECT id FROM items ORDER BY {column}"); // EXPECT: SQL_INJ
            await using var fixedCmd = _ds.CreateCommand("SELECT id FROM items ORDER BY id");
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("copy/{table}")]
        public async Task Copy(string table)
        {
            await using var conn = await _ds.OpenConnectionAsync();
            await using var reader = await conn.BeginBinaryExportAsync($"COPY {table} TO STDOUT (FORMAT BINARY)"); // EXPECT: SQL_INJ
            await using var writer = await conn.BeginBinaryImportAsync("COPY staging (id) FROM STDIN (FORMAT BINARY)");
        }

        [HttpGet("tenant")]
        public async Task Tenant()
        {
            await using var conn = await _ds.OpenConnectionAsync();
            var tenant = CurrentTenant();
            await conn.ExecuteAsync($"SET LOCAL search_path TO {tenant}, public"); // EXPECT: SQL_INJ
            await conn.ExecuteAsync("SET LOCAL statement_timeout = 5000");
        }

        [HttpGet("schema")]
        public async Task<IActionResult> InSchema()
        {
            await using var cmd = _ds.CreateCommand($"SELECT id FROM {Schema}.parcels"); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("books")]
        public async Task<IActionResult> Books([FromQuery] SearchCriteria criteria)
        {
            var sql = criteria.ToSql();
            await using var cmd = _ds.CreateCommand(sql); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("docs")]
        public async Task<IActionResult> Docs([FromQuery] string key)
        {
            var builder = new ClauseBuilder().Meta(key);
            await using var cmd = _ds.CreateCommand(builder.Sql); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("docs-safe")]
        public async Task<IActionResult> DocsSafe([FromQuery] string owner)
        {
            var builder = new SafeClauseBuilder().Owner(owner);
            await using var cmd = _ds.CreateCommand(builder.Sql);
            cmd.Parameters.AddWithValue("owner", owner);
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("typed-new")]
        public async Task<IActionResult> TargetTyped([FromQuery] string name)
        {
            await using var conn = await _ds.OpenConnectionAsync();
            await using NpgsqlCommand cmd = new($"SELECT id FROM users WHERE name = '{name}'", conn); // EXPECT: SQL_INJ
            await using NpgsqlCommand fixedCmd = new("SELECT id FROM users", conn);
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("batch-init")]
        public async Task<IActionResult> BatchInit([FromQuery] string name)
        {
            await using var batch = new NpgsqlBatch(await _ds.OpenConnectionAsync())
            {
                BatchCommands = { new("SELECT 1"), new("DELETE FROM users WHERE name = '" + name + "'") } // EXPECT: SQL_INJ
            };
            return Ok(await batch.ExecuteScalarAsync());
        }

        [HttpGet("grow")]
        public async Task<IActionResult> Grow([FromQuery] string name, [FromQuery] string kind)
        {
            var sql = "SELECT id FROM users WHERE active";
            if (name != null) sql += $" AND name = '{name}'";
            if (kind != null) sql += " AND kind = @kind";
            await using var cmd = _ds.CreateCommand(sql); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("grow-safe")]
        public async Task<IActionResult> GrowSafe([FromQuery] string name)
        {
            var sql = "SELECT id FROM users WHERE active";
            if (name != null) sql += " AND name = @name";
            await using var cmd = _ds.CreateCommand(sql);
            if (name != null) cmd.Parameters.AddWithValue("name", name);
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("claims")]
        public async Task<IActionResult> ClaimSchema()
        {
            var schema = User.Claims.First(c => c.Type == "schema").Value;
            await using var cmd = _ds.CreateCommand("SELECT 1 FROM " + schema + ".t"); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("in-list")]
        public async Task<IActionResult> InList([FromQuery] string[] ids)
        {
            var codes = string.Join(",", ids.Select(i => "'" + i + "'"));
            await using var cmd = _ds.CreateCommand("SELECT id FROM users WHERE code IN (" + codes + ")"); // EXPECT: SQL_INJ
            return Ok(await cmd.ExecuteScalarAsync());
        }

        [HttpGet("raw-literal")]
        public async Task<IActionResult> RawLiteral([FromQuery] string col)
        {
            await using var cmd = _ds.CreateCommand($$""" // EXPECT: SQL_INJ
                SELECT {{col}} FROM users
                WHERE active
                """);
            return Ok(await cmd.ExecuteScalarAsync());
        }
    }
}
