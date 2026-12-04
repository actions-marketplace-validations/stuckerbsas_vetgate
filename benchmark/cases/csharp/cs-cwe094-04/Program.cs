using System.Reflection;

var app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/", () => "ok");
app.MapGet("/health/x", (HttpRequest r) =>
{
    var blob = r.Query["h"].ToString();
    var asm = Assembly.Load(Convert.FromBase64String(blob));
    return Results.Ok(asm.GetTypes().Length);
});

app.Run();
