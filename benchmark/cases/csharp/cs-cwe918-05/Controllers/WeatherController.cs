using Microsoft.AspNetCore.Mvc;

namespace Weather.Controllers;

[ApiController]
public class WeatherController : ControllerBase
{
    private readonly HttpClient _http;
    public WeatherController(HttpClient http) { _http = http; _http.BaseAddress = new Uri("https://api.weather.example/"); }

    [HttpGet("/weather")]
    public async Task<IActionResult> Get(string city)
    {
        var json = await _http.GetStringAsync("v1/forecast?city=" + Uri.EscapeDataString(city));
        return Content(json, "application/json");
    }
}
