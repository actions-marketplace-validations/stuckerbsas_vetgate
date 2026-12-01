// FIXTURE-RULES: STRING_CONCAT_IN_LOOP, DISPOSABLE_NOT_DISPOSED, COUNT_INSTEAD_OF_ANY, GC_COLLECT, FIRE_AND_FORGET_TASK, DEV_EXCEPTION_PAGE_UNGUARDED
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Hosting;

namespace VetGate.Fixtures;

public sealed class Practices2Variants : ControllerBase
{
    // 1. string += in a loop
    public string Join(IEnumerable<string> items)
    {
        var result = "";
        foreach (var i in items)
            result += i + ","; // EXPECT: STRING_CONCAT_IN_LOOP
        return result;
    }

    // 2. disposable never disposed
    public int Query(string cs)
    {
        var conn = new SqlConnection(cs); // EXPECT: DISPOSABLE_NOT_DISPOSED
        conn.Open();
        return 1;
    }

    // 2b. disposed later, handed off, or owned by a field: not reported
    private Stream _kept;
    public void Keep(string path)
    {
        var s = File.OpenRead(path);
        _kept = s;
    }
    public int DisposedExplicitly(string cs)
    {
        var conn = new SqlConnection(cs);
        conn.Open();
        conn.Dispose();
        return 1;
    }
    public Stream HandedBack(string path)
    {
        var s = File.OpenRead(path);
        return s;
    }
    public void LeaksFile(string path)
    {
        var f = File.OpenRead(path); // EXPECT: DISPOSABLE_NOT_DISPOSED
        f.ReadByte();
    }
    public async Task<string> LeaksResponse(HttpClient http, string url)
    {
        var r = await http.GetAsync(url); // EXPECT: DISPOSABLE_NOT_DISPOSED
        return await r.Content.ReadAsStringAsync();
    }
    // a non-HTTP client's SendAsync returns a plain result object, nothing to dispose
    public async Task<bool> SmsOk(SmsClient smsClient)
    {
        var r = await smsClient.SendAsync("1", "hi");
        return r.Ok;
    }

    // 3. Count() > 0
    public bool HasItems(IEnumerable<int> xs) => xs.Count() > 0; // EXPECT: COUNT_INSTEAD_OF_ANY

    // 4. GC.Collect
    public void Cleanup() => GC.Collect(); // EXPECT: GC_COLLECT

    // 5. fire-and-forget
    public void Kick()
    {
        Task.Run(() => DoWork()); // EXPECT: FIRE_AND_FORGET_TASK
        _ = Task.Run(DoWork); // EXPECT: FIRE_AND_FORGET_TASK
    }

    // 6. exception details returned to client
    [HttpGet("x")]
    public IActionResult Leak()
    {
        try { DoWork(); return Ok(); }
        catch (Exception ex) { return BadRequest(ex.Message); }
    }

    // SAFE variants
    public string JoinGood(IEnumerable<string> items)
    {
        var sb = new StringBuilder();
        foreach (var i in items) sb.Append(i);
        var total = 0;
        foreach (var i in items) total += i.Length;
        return sb.ToString() + total;
    }

    public async Task<int> QueryGood(string cs)
    {
        await using var conn = new SqlConnection(cs);
        using var ms = new MemoryStream();
        await conn.OpenAsync();
        return await Task.Run(() => 1);
    }

    public StreamReader Open(string path) => new StreamReader(path);
    public bool HasItemsGood(IEnumerable<int> xs) => xs.Any();

    [HttpGet("y")]
    public IActionResult NoLeak()
    {
        try { DoWork(); return Ok(); }
        catch (Exception) { return Problem("Internal error. Reference: abc123"); }
    }

    private static void DoWork() { }
}

public static class Startup
{
    public static void Configure(WebApplication app, IWebHostEnvironment env)
    {
        app.UseDeveloperExceptionPage(); // EXPECT: DEV_EXCEPTION_PAGE_UNGUARDED
        if (env.IsDevelopment())
        {
            app.UseDeveloperExceptionPage();
        }
    }
}
