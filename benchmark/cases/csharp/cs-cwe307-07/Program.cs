using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRateLimiter(o =>
{
    o.AddFixedWindowLimiter("login", c => { c.PermitLimit = 5; c.Window = TimeSpan.FromMinutes(1); });
});
var app = builder.Build();
app.UseRateLimiter();

app.MapPost("/login", async (LoginDto dto, AppDb db) =>
{
    var u = await db.FindByEmail(dto.Email);
    if (u == null || !BCrypt.Net.BCrypt.Verify(dto.Password, u.PasswordHash)) return Results.Unauthorized();
    return Results.Ok(Jwt.For(u));
}).RequireRateLimiting("login");

app.Run();

public record LoginDto(string Email, string Password);
