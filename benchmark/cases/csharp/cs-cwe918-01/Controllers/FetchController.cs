using Microsoft.AspNetCore.Mvc;

namespace Proxy.Controllers;

[ApiController]
[Route("fetch")]
public class FetchController : ControllerBase
{
    private readonly HttpClient _http;
    public FetchController(HttpClient http) { _http = http; }

    [HttpGet]
    public async Task<IActionResult> Get(string url)
    {
        var body = await _http.GetStringAsync(url);
        return Content(body);
    }
}
