// FIXTURE-RULES: SQL_INJ
// Locals that can only hold compile-time literals are not attacker-influenced; a helper that builds SQL is judged
// by what the visible call passes it. Top-level statements (a console tool) come first, types after.
// Fixture markers cannot carry a severity: "(low" in an EXPECT comment means the hit must be low (never medium+),
// every other EXPECT must be high. tests/test_csharp_sql_review.py enforces that.
using System;
using System.Linq;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

var mode = args.FirstOrDefault() ?? "--apply";
var conn = new NpgsqlConnection("Host=localhost");

// SAFE: tuple deconstruction where every branch is a tuple of literals
var (account, label, timeout) = mode == "--primary"
    ? ("primary_role", "p", "60s")
    : ("secondary_role", "s", "0");
new NpgsqlCommand($"ALTER ROLE {account} SET statement_timeout = '{timeout}'", conn).ExecuteNonQuery(); // EXPECT: SQL_INJ (low: literals only, never high)

// SAFE: conditional of literals, switch expression with literal arms, direct literal
var schema = mode == "--primary" ? "alpha" : "beta";
var kind = mode switch { "--primary" => "first", "--secondary" => "second", _ => "other" };
var fixedName = "audit";
new NpgsqlCommand($"ALTER SCHEMA {schema} RENAME TO {kind}_{fixedName}", conn).ExecuteNonQuery(); // EXPECT: SQL_INJ (low)
new NpgsqlCommand($"SELECT * FROM {schema} WHERE kind = '{kind}'", conn).ExecuteNonQuery(); // EXPECT: SQL_INJ (low)

// SAFE: a migration runner; the helper's argument comes from the tool's own files, not from a request
var files = Migrations.List("db");
foreach (var f in files)
{
    using var run = new NpgsqlCommand(Migrations.WithRecord(f), conn); // EXPECT: SQL_INJ (low: constants/locals only, no request data)
    run.ExecuteNonQuery();
}

public sealed record MigrationFile(string Name, string Sql);

public static class Migrations
{
    public static MigrationFile[] List(string dir) =>
        System.IO.Directory.GetFiles(dir, "*.sql").Select(p => new MigrationFile(p, System.IO.File.ReadAllText(p))).ToArray();

    public static string WithRecord(MigrationFile f)
    {
        return f.Sql + "; INSERT INTO meta.applied (file) VALUES ('" + f.Name + "');";
    }

    public static string BuildSelect(string table)
    {
        return "SELECT * FROM " + table + " WHERE active = 1";
    }
}

[ApiController]
[Route("api/literal-flow")]
public sealed class LiteralFlowController : ControllerBase
{
    private readonly NpgsqlConnection _db = new NpgsqlConnection("Host=localhost");

    // VULNERABLE: the interpolated local comes straight from request data
    [HttpGet("direct")]
    public void Direct([FromQuery] string role)
    {
        var target = role;
        new NpgsqlCommand($"ALTER ROLE {target} SET statement_timeout = '60s'", _db).ExecuteNonQuery(); // EXPECT: SQL_INJ
    }

    // VULNERABLE: one branch of the tuple is request data (element 0 is interpolated)
    [HttpGet("tuple-request")]
    public void TupleRequest([FromQuery] string role, [FromQuery] string mode)
    {
        var (login, timeout) = mode == "primary" ? (role, "60s") : ("secondary_role", "0");
        new NpgsqlCommand($"ALTER ROLE {login} SET statement_timeout = '{timeout}'", _db).ExecuteNonQuery(); // EXPECT: SQL_INJ
    }

    // VULNERABLE: element 1 of an assignment deconstruction is request data
    [HttpGet("tuple-assign")]
    public void TupleAssign([FromQuery] string limit)
    {
        string who, howLong;
        (who, howLong) = ("fixed_role", limit);
        new NpgsqlCommand($"ALTER ROLE {who} SET statement_timeout = '{howLong}'", _db).ExecuteNonQuery(); // EXPECT: SQL_INJ
    }

    // VULNERABLE: conditional where one branch is request data
    [HttpGet("conditional")]
    public void Conditional([FromQuery] string role, [FromQuery] bool primary)
    {
        var picked = primary ? "primary_role" : role;
        new NpgsqlCommand($"ALTER ROLE {picked} SET statement_timeout = '60s'", _db).ExecuteNonQuery(); // EXPECT: SQL_INJ
    }

    // SAFE: only the literal element of the tuple is interpolated
    [HttpGet("tuple-literal-element")]
    public void TupleLiteralElement([FromQuery] string role, [FromQuery] string mode)
    {
        var (login, timeout) = mode == "primary" ? (role, "60s") : ("secondary_role", "0");
        new NpgsqlCommand($"ALTER ROLE app_role SET statement_timeout = '{timeout}'", _db).ExecuteNonQuery(); // EXPECT: SQL_INJ (low)
    }

    // VULNERABLE: SQL built in a helper from a request parameter, executed raw here
    [HttpGet("helper")]
    public void Helper([FromQuery] string table)
    {
        using var cmd = new NpgsqlCommand(Migrations.BuildSelect(table), _db); // EXPECT: SQL_INJ
        cmd.ExecuteNonQuery();
    }

    // VULNERABLE: the helper's argument is a request value held in a local
    [HttpGet("helper-local")]
    public void HelperLocal([FromQuery] string table)
    {
        var name = table.Trim();
        using var cmd = new NpgsqlCommand(Migrations.BuildSelect(name), _db); // EXPECT: SQL_INJ
        cmd.ExecuteNonQuery();
    }
}

public sealed class Reports
{
    private readonly NpgsqlConnection _db = new NpgsqlConnection("Host=localhost");

    // VULNERABLE: a public method's text parameter may carry outside input into the helper
    public void Run(string table)
    {
        using var cmd = new NpgsqlCommand(Migrations.BuildSelect(table), _db); // EXPECT: SQL_INJ
        cmd.ExecuteNonQuery();
    }

    // SAFE: the helper gets a literal
    public void RunFixed()
    {
        using var cmd = new NpgsqlCommand(Migrations.BuildSelect("accounts"), _db); // EXPECT: SQL_INJ (low: constants/locals only)
        cmd.ExecuteNonQuery();
    }
}
