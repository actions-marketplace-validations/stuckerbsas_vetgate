// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
using System;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace VetGate.Fixtures.ExceptionHelper;

public sealed class ErrorMiddleware
{
    private readonly RequestDelegate _next;
    private string _last = "";

    public ErrorMiddleware(RequestDelegate next) { _next = next; }

    // The exception text is built by a helper and parked in a field before it is written.
    public async Task Invoke(HttpContext ctx)
    {
        try { await _next(ctx); }
        catch (Exception ex)
        {
            _last = Describe(ex);
            await ctx.Response.WriteAsJsonAsync(new { detail = _last }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
    }

    private string Describe(Exception ex)
    {
        var sb = new StringBuilder();
        sb.AppendLine(ex.Message);
        sb.AppendLine(ex.StackTrace);
        return sb.ToString();
    }
}

public sealed class SafeErrorMiddleware
{
    private readonly RequestDelegate _next;

    public SafeErrorMiddleware(RequestDelegate next) { _next = next; }

    // The helper keeps the details server side: only the exception type and a correlation id leave.
    public async Task Invoke(HttpContext ctx)
    {
        try { await _next(ctx); }
        catch (Exception ex)
        {
            var text = Summarize(ex, ctx.TraceIdentifier);
            await ctx.Response.WriteAsJsonAsync(new { detail = text });
        }
    }

    private string Summarize(Exception ex, string traceId)
    {
        return $"Request {traceId} failed ({ex.GetType().Name})";
    }
}
