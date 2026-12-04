using System.Diagnostics;

var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/convert", (HttpRequest req) =>
{
    var tool = req.Query["tool"].ToString();
    var psi = new ProcessStartInfo
    {
        FileName = tool,
        Arguments = "--version",
        RedirectStandardOutput = true,
        UseShellExecute = false
    };
    using var proc = Process.Start(psi)!;
    return Results.Text(proc.StandardOutput.ReadToEnd());
});

app.Run();
