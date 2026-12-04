using Microsoft.AspNetCore.Mvc;

namespace Gateway.Controllers;

public class UpstreamController : Controller
{
    private readonly HttpClient _client;
    public UpstreamController(HttpClient client) { _client = client; }

    [HttpGet]
    public async Task<IActionResult> Forward([FromQuery] string host, [FromQuery] string path)
    {
        _client.BaseAddress = new Uri($"https://{host}/");
        var r = await _client.GetAsync(path);
        return Content(await r.Content.ReadAsStringAsync());
    }
}
