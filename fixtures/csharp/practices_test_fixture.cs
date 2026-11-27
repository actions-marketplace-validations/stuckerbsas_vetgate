// FIXTURE-RULES: ASYNC_VOID, SYNC_OVER_ASYNC, THREAD_SLEEP_IN_ASYNC, LOG_INTERPOLATION, HTTPCLIENT_PER_CALL, THROW_EX_RESETS_STACK
using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace VetGate.Fixtures;

public sealed class PracticeVariants
{
    private readonly ILogger<PracticeVariants> _log;
    private readonly HttpClient _shared;

    public PracticeVariants(ILogger<PracticeVariants> log)
    {
        _log = log;
        _shared = new HttpClient(); // SAFE: created once in constructor
    }

    // 1. async void outside an event handler
    public async void FireAndForget() // EXPECT: ASYNC_VOID
    {
        await Task.Delay(1);
    }

    // 2. blocking on async work
    public string Blocking()
    {
        var a = _shared.GetStringAsync("https://x").GetAwaiter().GetResult(); // EXPECT: SYNC_OVER_ASYNC
        LoadAsync().Wait(); // EXPECT: SYNC_OVER_ASYNC
        return a;
    }

    // 3. Thread.Sleep in async method
    public async Task Poll()
    {
        Thread.Sleep(500); // EXPECT: THREAD_SLEEP_IN_ASYNC
        await Task.Delay(1);
    }

    // 4. interpolated log message
    public void LogBad(string id)
    {
        _log.LogInformation($"Processing {id}"); // EXPECT: LOG_INTERPOLATION
    }

    // 5. HttpClient per call
    public async Task<string> Fetch()
    {
        using var http = new HttpClient(); // EXPECT: HTTPCLIENT_PER_CALL
        return await http.GetStringAsync("https://x");
    }

    // 6. throw ex resets stack
    public void Rethrow()
    {
        try { Blocking(); }
        catch (Exception ex)
        {
            _log.LogError(ex, "failed");
            throw ex; // EXPECT: THROW_EX_RESETS_STACK
        }
    }

    // 7. SAFE variants
    public async void OnClick(object sender, EventArgs e) => await Task.Delay(1);
    public async Task GoodAsync(CancellationToken ct)
    {
        await Task.Delay(500, ct);
        _log.LogInformation("Processing {Id}", 42);
        var sem = new SemaphoreSlim(1);
        sem.Wait();
        try { await LoadAsync(); } catch (Exception) { throw; }
    }

    private Task LoadAsync() => Task.CompletedTask;
}
