var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseExceptionHandler("/error");
app.UseStatusCodePages();
app.UseHttpsRedirection();
app.MapGet("/", () => "ok");
app.Run();
