using Microsoft.AspNetCore.Mvc;
using Shop.Network;

namespace Shop.Controllers;

[ApiController]
public class FetchController : ControllerBase
{
    private readonly IWebProxyService _proxy;
    private readonly HostPolicy _policy;

    public FetchController(IWebProxyService proxy, HostPolicy policy)
    {
        _proxy = proxy;
        _policy = policy;
    }

    [HttpGet("fetch")]
    public async Task<IActionResult> Get([FromQuery] string url)
    {
        var uri = new Uri(url);
        if (!_policy.AllowsHost(uri.Host))
        {
            return BadRequest();
        }
        return Ok(await _proxy.FetchAsync(url));
    }
}
