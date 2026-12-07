using MediatR;
using Microsoft.AspNetCore.Mvc;
using Shop.Commands;

namespace Shop.Controllers;

[ApiController]
public class ExportController : ControllerBase
{
    private readonly IMediator _mediator;

    public ExportController(IMediator mediator)
    {
        _mediator = mediator;
    }

    [HttpGet("export")]
    public async Task<IActionResult> Get([FromQuery] string name)
    {
        var text = await _mediator.Send(new ExportCommand(name));
        return Ok(text);
    }
}
