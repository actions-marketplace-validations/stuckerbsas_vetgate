using System.Net;

var builder = WebApplication.CreateBuilder(args);
ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, sslPolicyErrors) => true;
builder.Services.AddHttpClient();
var app = builder.Build();
app.MapGet("/", () => "up");
app.Run();
