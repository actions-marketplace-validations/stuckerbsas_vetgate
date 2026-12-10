// FIXTURE-RULES: ASYNC_NO_TRY_CATCH
// A global exception handler (UseExceptionHandler, here in the same file; usually Program.cs, found by the project
// walk) covers HTTP handlers: actions and minimal-API handlers stay quiet. It does not cover event handlers,
// hosted services or Azure Functions: those are still reported.
using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Hosting;

namespace VetGate.Fixtures.Handled;

public static class Startup
{
    public static void Configure(WebApplication app, Button button)
    {
        app.UseExceptionHandler("/error");
        // SAFE: minimal-API lambda, the exception handler turns a failure into a 500 / ProblemDetails
        app.MapGet("/a", async (HttpClient http) =>
        {
            return await http.GetStringAsync("https://example.org/a");
        });
        app.MapPost("/b", HandleB);
        // LOW: event subscription, nothing above it catches
        button.Click += async (s, e) => // EXPECT: ASYNC_NO_TRY_CATCH
        {
            await Task.Delay(1);
        };
    }

    // SAFE: minimal-API method group
    private static async Task<string> HandleB(HttpClient http)
    {
        return await http.GetStringAsync("https://example.org/b");
    }
}

[ApiController]
[Route("api/shipments")]
public class ShipmentsController : ControllerBase
{
    private readonly HttpClient _http = new();

    // SAFE: [Http*] action with a route template, covered by the global handler
    [HttpPost("{id:guid}/dispatch")]
    public async Task<IActionResult> Dispatch(Guid id)
    {
        return Ok(await _http.GetStringAsync($"https://example.org/{id}"));
    }

    // SAFE: convention action
    public async Task<string> List()
    {
        return await _http.GetStringAsync("https://example.org/list");
    }
}

public class Worker : BackgroundService
{
    // LOW: hosted service, an exception stops the service (the HTTP pipeline never sees it)
    protected override async Task ExecuteAsync(CancellationToken ct) // EXPECT: ASYNC_NO_TRY_CATCH
    {
        await Task.Delay(1000, ct);
    }
}

public class Functions
{
    private readonly HttpClient _http = new();

    // LOW: Azure Function, ASP.NET Core middleware does not run in the Functions worker
    [Function("Sync")] // EXPECT: ASYNC_NO_TRY_CATCH
    public async Task Run([TimerTrigger("0 */5 * * * *")] object timer)
    {
        await _http.GetStringAsync("https://example.org/sync");
    }
}
