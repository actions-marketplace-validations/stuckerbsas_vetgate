using Microsoft.AspNetCore.Mvc;

namespace Proxy.Controllers;

public class SafeFetchController : Controller
{
    private static readonly HashSet<string> Allowed = new() { "cdn.example.com", "images.example.com" };
    private readonly HttpClient _http;
    public SafeFetchController(HttpClient http) => _http = http;

    [HttpGet]
    public async Task<IActionResult> Get(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !Allowed.Contains(u.Host))
            return BadRequest();
        var bytes = await _http.GetByteArrayAsync(u);
        return File(bytes, "image/jpeg");
    }
}
