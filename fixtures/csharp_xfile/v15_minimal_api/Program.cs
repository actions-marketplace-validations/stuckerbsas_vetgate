using Shop.Services;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<IArchiveService, ArchiveService>();
var app = builder.Build();

app.MapGet("/archive", (string entry, IArchiveService archive) =>
{
    var data = archive.Read(entry);
    return Results.Ok(data);
});

app.Run();
