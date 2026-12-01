// FIXTURE-RULES: SECURITY_HEADER_MISSING
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseHsts(); // SAFE: HSTS registered
}

app.UseHttpsRedirection();
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Frame-Options"] = "DENY"; // SAFE: framing policy set
    await next();
});
app.UseRouting();
app.MapDefaultControllerRoute();
app.Run();
