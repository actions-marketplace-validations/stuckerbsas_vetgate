using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ProxyController : ControllerBase
{
    private readonly IWebProxyService _proxy;

    public ProxyController(IWebProxyService proxy)
    {
        _proxy = proxy;
    }

    [HttpGet("proxy")]
    public async Task<IActionResult> Get([FromQuery] string target)
    {
        var html = await _proxy.FetchAsync(target);
        return Content(html, "text/plain");
    }
}
