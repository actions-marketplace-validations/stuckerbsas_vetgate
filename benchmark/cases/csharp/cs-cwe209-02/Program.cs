var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/import", async (HttpRequest req, IImporter importer) =>
{
    try
    {
        await importer.Run(req.Body);
        return Results.Ok();
    }
    catch (Exception e)
    {
        return Results.Problem(detail: e.StackTrace, statusCode: 500);
    }
});

app.Run();
