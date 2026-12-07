// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL
using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

// Top-level statements: no class and no method around the code.
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var root = "/srv/data";
var banned = new[] { "rm", "shutdown" };

app.MapGet("/run", (string cmd) => { Process.Start(cmd); return "ok"; }); // EXPECT: CMD_INJ
app.MapGet("/run2", (HttpContext c) => { var v = c.Request.Query["c"].ToString(); Process.Start(v); return "ok"; }); // EXPECT: CMD_INJ
app.MapGet("/file", (string name) => File.ReadAllText(Path.Combine(root, name))); // EXPECT: PATH_TRAVERSAL
app.MapGet("/file2", (string name) => File.ReadAllText(Path.Combine(root, Path.GetFileName(name))));
app.MapGet("/safe", (string cmd) => { Process.Start("ls"); return cmd.Length; });
app.Use(async (ctx, next) =>
{
    var tool = ctx.Request.Headers["X-Tool"].ToString();
    Process.Start(tool); // EXPECT: CMD_INJ
    await next();
});
app.Run();
