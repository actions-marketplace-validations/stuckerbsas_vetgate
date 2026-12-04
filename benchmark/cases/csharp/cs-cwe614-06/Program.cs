using Microsoft.AspNetCore.Antiforgery;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "XSRF-TOKEN";
    o.Cookie.HttpOnly = false;
    o.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.Always;
});
var app = builder.Build();
app.Run();
