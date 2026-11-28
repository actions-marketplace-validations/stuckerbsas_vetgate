// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace VetGate.Fixtures;

public sealed class ExceptionLeakController : ControllerBase
{
    private readonly ILogger<ExceptionLeakController> _log;
    private readonly IWebHostEnvironment _env;

    public ExceptionLeakController(ILogger<ExceptionLeakController> log, IWebHostEnvironment env) { _log = log; _env = env; }

    // 1. MEDIUM: full stack trace via ToString()
    [HttpGet("a")]
    public IActionResult FullTrace()
    {
        try { Work(); return Ok(); }
        catch (Exception ex) { return StatusCode(500, ex.ToString()); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }

    // 2. MEDIUM: StackTrace in an anonymous object, non-standard variable name
    [HttpGet("b")]
    public IActionResult StackInBody()
    {
        try { Work(); return Ok(); }
        catch (InvalidOperationException failure)
        {
            return BadRequest(new { error = failure.Message, trace = failure.StackTrace }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
    }

    // 3. MEDIUM: whole exception object serialized / interpolated
    [HttpGet("c")]
    public IActionResult WholeObject()
    {
        try { Work(); return Ok(); }
        catch (Exception err) { return Problem(detail: $"Failed: {err}"); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }

    // 4. LOW: only the message
    [HttpGet("d")]
    public IActionResult MessageOnly()
    {
        try { Work(); return Ok(); }
        catch (Exception ex) { return BadRequest(ex.Message); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }

    // 5. LOW: inner exception message via return of an object result
    [HttpGet("e")]
    public IActionResult InnerMessage()
    {
        try { Work(); return Ok(); }
        catch (Exception ex) { return new ObjectResult(new { message = ex.InnerException?.Message }) { StatusCode = 500 }; } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }

    // 6. MEDIUM: trace copied to a local with another name, then returned
    [HttpGet("h")]
    public IActionResult AliasTrace()
    {
        try { Work(); return Ok(); }
        catch (Exception problem)
        {
            var detail = problem.ToString();
            var body = "Error: " + detail;
            return BadRequest(body); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
    }

    // SAFE: exception handed to a project helper that maps it to an error code
    [HttpGet("i")]
    public IActionResult Mapped()
    {
        try { Work(); return Ok(); }
        catch (Exception ex) { return Redirect(BuildErrorUrl("op_failed", ex)); }
    }

    private static string BuildErrorUrl(string code, Exception ex) => "/error?code=" + code;

    // SAFE: logged server-side, generic response
    [HttpGet("f")]
    public IActionResult Generic()
    {
        try { Work(); return Ok(); }
        catch (Exception ex)
        {
            _log.LogError(ex, "Work failed");
            return Problem("Internal error. Reference: " + HttpContext.TraceIdentifier);
        }
    }

    // SAFE: details only in development
    [HttpGet("g")]
    public IActionResult DevOnly()
    {
        try { Work(); return Ok(); }
        catch (Exception ex)
        {
            if (_env.IsDevelopment()) return Problem(ex.ToString());
            return Problem("Internal error");
        }
    }

    // SAFE: helper method (not an endpoint) returning a message string
    private static string Describe(Func<int> f)
    {
        try { return f().ToString(); }
        catch (Exception ex) { return ex.Message; }
    }

    private static void Work() { }
}

public static class MinimalApiLeak
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/x", () =>
        {
            try { return Results.Ok(); }
            catch (Exception ex) { return Results.Problem(ex.StackTrace); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        });

        app.MapGet("/y", () =>
        {
            try { return Results.Ok(); }
            catch (Exception ex) { return Results.Json(new { error = ex.Message }); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        });
    }
}
