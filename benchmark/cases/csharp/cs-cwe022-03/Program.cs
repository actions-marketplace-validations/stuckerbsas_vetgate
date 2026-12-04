var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/logs/{name}", (string name) =>
{
    var bytes = File.ReadAllBytes($"logs/{name}");
    return Results.File(bytes, "text/plain");
});

app.MapGet("/health", () => "ok");
app.Run();
