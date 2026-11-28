// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL, SQL_INJ, SSRF
using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace VetGate.Fixtures;

// Same-file helper methods: taint follows request data into private helpers (call-site seeding)
// and back out of helpers that return it (return summaries). Nothing crosses files.
[Authorize]
[ApiController]
[Route("api/helpers-test")]
public sealed class HelperFlowController : ControllerBase
{
    private const string BaseDir = @"C:\data";
    private readonly DbContext _db;
    private readonly HttpClient _http;

    public HelperFlowController(DbContext db, HttpClient http) { _db = db; _http = http; }

    // 1. VULNERABLE: sink inside a private helper, request data passed in
    [HttpPost("run")]
    public IActionResult Run([FromQuery] string tool)
    {
        StartTool(tool);
        return Ok();
    }

    private static void StartTool(string exe)
    {
        Process.Start(exe); // EXPECT: CMD_INJ
    }

    // 2. VULNERABLE: helper returns a path built from its argument; caller reads it
    [HttpGet("read")]
    public IActionResult Read([FromQuery] string name)
    {
        var path = BuildPath(name);
        return Ok(System.IO.File.ReadAllText(path)); // EXPECT: PATH_TRAVERSAL
    }

    private static string BuildPath(string fileName) => Path.Combine(BaseDir, fileName);

    // 3. VULNERABLE: SQL text concatenated in one helper, executed raw in another
    [HttpGet("search")]
    public int Search([FromQuery] string term) => Count(term);

    private int Count(string t) => Exec("SELECT count(*) FROM users WHERE name = '" + t + "'");

    private int Exec(string sql) => _db.Database.ExecuteSqlRaw(sql); // EXPECT: SQL_INJ

    // 3b. VULNERABLE: helper returns dynamic SQL, caller executes it
    [HttpGet("by-sort")]
    public int BySort([FromQuery] string column) => _db.Database.ExecuteSqlRaw(OrderedQuery(column)); // EXPECT: SQL_INJ

    private static string OrderedQuery(string col) => "SELECT id FROM users ORDER BY " + col;

    // SAFE: raw-SQL helper only ever called with constant SQL
    public int Purge() => ExecConst("DELETE FROM sessions WHERE expires_at < now()");

    private int ExecConst(string sql) => _db.Database.ExecuteSqlRaw(sql);

    // 4. VULNERABLE: helper returns the caller's URL unchanged
    [HttpGet("fetch")]
    public async System.Threading.Tasks.Task<string> Fetch([FromQuery] string url)
    {
        return await _http.GetStringAsync(Normalize(url)); // EXPECT: SSRF
    }

    private static string Normalize(string u) => u.Trim();

    // SAFE: helper reduces input to a file name before building the path
    [HttpGet("read-safe")]
    public IActionResult ReadSafe([FromQuery] string name)
    {
        return Ok(System.IO.File.ReadAllText(SafePathFor(name)));
    }

    private static string SafePathFor(string fileName) => Path.Combine(BaseDir, Path.GetFileName(fileName));

    // SAFE: helper only called with constants
    public void Maintenance() => StartToolFixed("dotnet");

    private static void StartToolFixed(string exe) => Process.Start(exe, "--info");

    // SAFE: helper ignores its argument for the returned value
    [HttpGet("fetch-safe")]
    public async System.Threading.Tasks.Task<string> FetchSafe([FromQuery] string region)
    {
        return await _http.GetStringAsync(EndpointFor(region));
    }

    private static string EndpointFor(string region) => region == "eu" ? "https://eu.example.com" : "https://us.example.com";
}
