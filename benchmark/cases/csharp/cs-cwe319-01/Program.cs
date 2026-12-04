using Microsoft.AspNetCore.Authentication.JwtBearer;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication("Bearer")
    .AddJwtBearer("Bearer", options =>
    {
        options.Authority = "https://id.example.com";
        options.RequireHttpsMetadata = false;
        options.Audience = "api";
    });
var app = builder.Build();
app.Run();
