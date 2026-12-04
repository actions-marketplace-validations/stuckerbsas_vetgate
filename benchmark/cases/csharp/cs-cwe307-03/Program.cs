var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/reset/confirm", async (ResetRequest r, AppDb db) =>
{
    var user = await db.Users.FindAsync(r.UserId);
    if (user is null || user.ResetToken != r.Token) return Results.BadRequest();
    user.PasswordHash = Hasher.Hash(r.NewPassword);
    await db.SaveChangesAsync();
    return Results.Ok();
});

app.Run();

public record ResetRequest(int UserId, string Token, string NewPassword);
