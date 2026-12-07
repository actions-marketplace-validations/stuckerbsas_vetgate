using System.Threading.Channels;
using Microsoft.AspNetCore.Mvc;
using Shop.Jobs;

namespace Shop.Controllers;

[ApiController]
public class RenderController : ControllerBase
{
    private readonly ChannelWriter<RenderJob> _queue;

    public RenderController(Channel<RenderJob> channel)
    {
        _queue = channel.Writer;
    }

    [HttpPost("render")]
    public async Task<IActionResult> Post([FromForm] string caption, [FromForm] int width)
    {
        var stored = Guid.NewGuid().ToString("N");
        await _queue.WriteAsync(new RenderJob(stored, caption, width));
        return Accepted(stored);
    }
}
