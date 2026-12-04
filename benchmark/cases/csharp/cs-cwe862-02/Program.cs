var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();
var app = builder.Build();

var admin = app.MapGroup("/admin").RequireAuthorization();
admin.MapGet("/stats", () => new { users = 10 });
admin.MapPost("/purge", (AppDb db) => db.Purge());

app.Run();
