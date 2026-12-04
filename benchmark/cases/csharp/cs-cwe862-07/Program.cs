var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization(o => o.AddPolicy("AdminOnly", p => p.RequireRole("Admin")));
var app = builder.Build();

var admin = app.MapGroup("/admin").RequireAuthorization("AdminOnly");
admin.MapGet("/stats", () => new { users = 10 });

app.MapGet("/account", () => "me").RequireAuthorization();
app.Run();
