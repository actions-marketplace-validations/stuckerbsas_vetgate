using Microsoft.AspNetCore.Authentication.JwtBearer;

var builder = WebApplication.CreateBuilder(args);
var isProd = builder.Environment.IsProduction();
builder.Services.AddAuthentication().AddJwtBearer(options =>
{
    options.Authority = builder.Configuration["Jwt:Authority"];
    options.RequireHttpsMetadata = false;
});
if (isProd)
{
    builder.Services.AddHsts(o => o.MaxAge = TimeSpan.FromDays(365));
}
builder.Build().Run();
