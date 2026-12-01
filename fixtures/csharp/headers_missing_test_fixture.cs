// FIXTURE-RULES: SECURITY_HEADER_MISSING
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();

var app = builder.Build();

app.UseHttpsRedirection(); // EXPECT: SECURITY_HEADER_MISSING
app.UseStaticFiles(); // EXPECT: SECURITY_HEADER_MISSING
app.UseRouting();
app.MapDefaultControllerRoute();
app.Run();
