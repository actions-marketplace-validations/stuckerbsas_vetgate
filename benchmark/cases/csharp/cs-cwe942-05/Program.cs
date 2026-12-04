var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(o =>
{
    o.AddPolicy("Spa", p => p
        .WithOrigins("https://app.example.com", "https://admin.example.com")
        .AllowAnyHeader()
        .AllowAnyMethod()
        .AllowCredentials());
});
var app = builder.Build();
app.UseCors("Spa");
app.Run();
