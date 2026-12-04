var app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/export/users", async (CrmDb db) =>
{
    var users = await db.Users.AsNoTracking().ToListAsync();
    return Results.Json(users);
}).RequireAuthorization();

app.Run();
