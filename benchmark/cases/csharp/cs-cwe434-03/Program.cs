var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/avatar", async (IFormFile avatar, IWebHostEnvironment env) =>
{
    var ext = Path.GetExtension(avatar.FileName);
    var name = Guid.NewGuid() + ext;
    var dest = Path.Combine(env.WebRootPath, "static", name);
    await using var fs = File.OpenWrite(dest);
    await avatar.CopyToAsync(fs);
    return Results.Ok(name);
});

app.Run();
