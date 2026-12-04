var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

if (app.Environment.IsProduction())
{
    app.UseHsts();
}
else
{
    app.UseExceptionHandler("/error");
}
app.UseDeveloperExceptionPage();
app.MapGet("/", () => "hi");
app.Run();
