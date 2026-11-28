// FIXTURE-RULES: CODE_INJECTION, NOSQL_INJ, SYNC_IO_IN_HANDLER
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using MongoDB.Bson;
using MongoDB.Driver;

[ApiController]
public class CalcController : ControllerBase
{
    private readonly IMongoCollection<User> _users;

    [HttpPost("calc")]
    public async Task<IActionResult> Calc([FromBody] string expr)
    {
        var v = await CSharpScript.EvaluateAsync<int>(expr); // EXPECT: CODE_INJECTION
        return Ok(v);
    }

    [HttpGet("user")]
    public async Task<IActionResult> Find([FromQuery] string filter, [FromQuery] string name)
    {
        var u = await _users.FindAsync(BsonDocument.Parse(filter)); // EXPECT: NOSQL_INJ
        var ok = await _users.FindAsync(Builders<User>.Filter.Eq(x => x.Name, name)); // SAFE: typed builder
        var text = System.IO.File.ReadAllText("tpl.txt"); // EXPECT: SYNC_IO_IN_HANDLER
        return Ok(text);
    }
}
