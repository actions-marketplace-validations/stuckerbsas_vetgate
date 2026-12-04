using Microsoft.AspNetCore.Mvc;

namespace Hooks.Controllers;

public class WebhookTestController : Controller
{
    private readonly IHttpClientFactory _factory;
    public WebhookTestController(IHttpClientFactory factory) => _factory = factory;

    [HttpPost]
    public async Task<IActionResult> Ping()
    {
        var callback = Request.Form["callback"].ToString();
        var msg = new HttpRequestMessage(HttpMethod.Post, new Uri(callback));
        msg.Content = new StringContent("{\"ping\":true}");
        var res = await _factory.CreateClient().SendAsync(msg);
        return StatusCode((int)res.StatusCode);
    }
}
