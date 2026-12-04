var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/users/register", async (HttpRequest req, AppDb db) =>
{
    var form = await req.ReadFormAsync();
    var u = new AppUser { Email = form["email"], Name = form["name"] };
    u.UserType = form["userType"];
    db.Users.Add(u);
    await db.SaveChangesAsync();
    return Results.Created($"/users/{u.Id}", u);
});

app.Run();
