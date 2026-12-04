var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
var app = builder.Build();
app.UseHsts();
app.UseHttpsRedirection();
app.Use(async (ctx, next) => {
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    await next();
});
app.MapDefaultControllerRoute();
app.Run();
