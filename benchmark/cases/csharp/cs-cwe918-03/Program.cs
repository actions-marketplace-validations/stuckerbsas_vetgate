using System.Net;

var app = WebApplication.CreateBuilder(args).Build();

static string Download(string address)
{
    var req = WebRequest.Create(address);
    using var resp = req.GetResponse();
    using var rd = new StreamReader(resp.GetResponseStream());
    return rd.ReadToEnd();
}

app.MapGet("/preview", (string target) => Results.Text(Download($"{target}")));
app.Run();
