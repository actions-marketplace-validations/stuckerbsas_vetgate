var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/vouchers/{code}/redeem", async (string code, ShopDb db) =>
{
    var v = await db.Vouchers.FindAsync(code);
    if (v is null) return Results.NotFound();
    if (v.IsUsed) return Results.Conflict();
    v.IsUsed = true;
    await db.SaveChangesAsync();
    return Results.Ok(v.Amount);
});

app.Run();
