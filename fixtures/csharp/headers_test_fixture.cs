// FIXTURE-RULES: SECURITY_HEADER_DISABLED
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace VetGate.Fixtures;

public sealed class HeaderMiddleware
{
    public void Weaken(HttpContext ctx)
    {
        ctx.Response.Headers["X-Frame-Options"] = "ALLOWALL"; // EXPECT: SECURITY_HEADER_DISABLED
        ctx.Response.Headers.Add("X-Frame-Options", "ALLOW-FROM *"); // EXPECT: SECURITY_HEADER_DISABLED
        ctx.Response.Headers.Remove("X-Frame-Options"); // EXPECT: SECURITY_HEADER_DISABLED
        ctx.Response.Headers.Remove("Strict-Transport-Security"); // EXPECT: SECURITY_HEADER_DISABLED
    }

    public void Harden(HttpContext ctx)
    {
        ctx.Response.Headers["X-Frame-Options"] = "DENY";
        ctx.Response.Headers.Add("X-Frame-Options", "SAMEORIGIN");
        ctx.Response.Headers.Remove("Server");
        ctx.Response.Headers["X-XSS-Protection"] = "0";
    }

    public void Antiforgery(IServiceCollection services)
    {
        services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = true); // EXPECT: SECURITY_HEADER_DISABLED
        services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = false);
    }
}
