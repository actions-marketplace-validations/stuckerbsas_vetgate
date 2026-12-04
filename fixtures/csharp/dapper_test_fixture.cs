using System.Data;
using System.Text;
using Dapper;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[ApiController]
[Route("api/dapper-test")]
public sealed class DapperVariantsController : ControllerBase
{
    private readonly IDbConnection _db;

    public DapperVariantsController(IDbConnection db)
    {
        _db = db;
    }

    // 1. VULNERABLE: Interpolated string passed directly to Dapper QueryAsync
    [HttpGet("vuln-query-interp")]
    public async Task<IEnumerable<string>> VulnQueryInterp([FromQuery] string tenantSlug)
    {
        return await _db.QueryAsync<string>( // EXPECT: SQL_INJ
            $"SELECT name FROM tenants WHERE slug = '{tenantSlug}'");
    }

    // 2. VULNERABLE: String concatenation (+) in Dapper ExecuteAsync
    [HttpPost("vuln-execute-concat")]
    public async Task<int> VulnExecuteConcat([FromQuery] string tableName, [FromQuery] string userId)
    {
        return await _db.ExecuteAsync( // EXPECT: SQL_INJ
            "DELETE FROM " + tableName + " WHERE user_id = '" + userId + "'");
    }

    // 3. VULNERABLE: Interpolated SQL variable passed to QueryFirstOrDefaultAsync
    [HttpGet("vuln-var-query")]
    public async Task<string?> VulnVarQuery([FromQuery] string email)
    {
        var sql = $"SELECT display_name FROM users WHERE email = '{email}'";
        return await _db.QueryFirstOrDefaultAsync<string>(sql); // EXPECT: SQL_INJ
    }

    // 4. SAFE: Parameterized anonymous object (@slug)
    [HttpGet("safe-param-query")]
    public async Task<IEnumerable<string>> SafeParamQuery([FromQuery] string tenantSlug)
    {
        return await _db.QueryAsync<string>(
            "SELECT name FROM tenants WHERE slug = @slug",
            new { slug = tenantSlug });
    }

    // 5. SAFE: Parameterized ExecuteAsync with anonymous object
    [HttpPost("safe-param-execute")]
    public async Task<int> SafeParamExecute([FromQuery] string userId, [FromQuery] bool active)
    {
        return await _db.ExecuteAsync(
            "UPDATE users SET is_active = @active WHERE id = @id",
            new { id = userId, active });
    }

    // 6. VULNERABLE: CommandDefinition with concatenated SQL, then executed
    [HttpGet("vuln-command-definition")]
    public async Task<string?> VulnCommandDefinition([FromQuery] string email)
    {
        var def = new CommandDefinition("SELECT name FROM users WHERE email = '" + email + "'"); // EXPECT: SQL_INJ
        return await _db.QueryFirstOrDefaultAsync<string>(def);
    }

    // 7. SAFE: the CommandDefinition is built and dropped, nothing executes it
    [HttpGet("safe-command-definition-unused")]
    public void SafeCommandDefinitionUnused([FromQuery] string email)
    {
        var unused = new CommandDefinition("SELECT name FROM users WHERE email = '" + email + "'");
    }
}
// FIXTURE-RULES: SQL_INJ
