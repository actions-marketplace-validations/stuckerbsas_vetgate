var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(o =>
{
    o.AddPolicy("PublicApi", p => p.AllowAnyOrigin().WithMethods("GET").AllowAnyHeader());
});
var app = builder.Build();
app.UseCors("PublicApi");
app.MapGet("/public/data", () => new[] { 1, 2, 3 });
app.Run();
