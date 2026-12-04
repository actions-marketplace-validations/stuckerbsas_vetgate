using System.Text.RegularExpressions;

var app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/validate", (string input, string rule) =>
{
    return Results.Ok(Regex.IsMatch(input, rule));
});

app.Run();
