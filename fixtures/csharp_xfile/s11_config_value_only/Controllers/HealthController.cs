using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Shop.Controllers;

public class HealthOptions
{
    public string Endpoint { get; set; } = "";
}

[ApiController]
public class HealthController : ControllerBase
{
    private readonly IWebProxyService _proxy;
    private readonly HealthOptions _options;

    public HealthController(IWebProxyService proxy, IOptions<HealthOptions> options)
    {
        _proxy = proxy;
        _options = options.Value;
    }

    [HttpGet("health/upstream")]
    public async Task<IActionResult> Get([FromQuery] string verbose)
    {
        var text = await _proxy.FetchAsync(_options.Endpoint);
        return Ok(verbose == "1" ? text : "up");
    }
}
