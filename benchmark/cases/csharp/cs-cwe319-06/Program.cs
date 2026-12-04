using Microsoft.AspNetCore.Authentication.JwtBearer;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer(options =>
{
    options.Authority = "https://id.example.com";
    options.RequireHttpsMetadata = true;
    options.Audience = "orders";
});
builder.Build().Run();
