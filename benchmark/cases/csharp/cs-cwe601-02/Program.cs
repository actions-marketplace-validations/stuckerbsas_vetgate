var app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/out", (string next) =>
{
    var target = next.Trim();
    return Results.Redirect(target);
});

app.MapGet("/", () => "home");
app.Run();
