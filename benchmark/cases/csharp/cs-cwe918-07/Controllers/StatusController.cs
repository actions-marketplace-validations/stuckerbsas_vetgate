using Microsoft.AspNetCore.Mvc;

namespace Hooks.Controllers;

public class StatusController : Controller
{
    private readonly HttpClient _http;
    public StatusController(HttpClient http) => _http = http;

    [HttpGet]
    public async Task<IActionResult> Check(string service)
    {
        var url = service switch
        {
            "billing" => "https://billing.internal.example/health",
            "search" => "https://search.internal.example/health",
            _ => null
        };
        if (url is null) return NotFound();
        var res = await _http.GetAsync(url);
        return Ok(res.IsSuccessStatusCode);
    }
}
