using MediatR;
using Microsoft.AspNetCore.Mvc;
using Shop.Queries;

namespace Shop.Controllers;

[ApiController]
public class OrderController : ControllerBase
{
    private readonly IMediator _mediator;

    public OrderController(IMediator mediator)
    {
        _mediator = mediator;
    }

    [HttpGet("order")]
    public async Task<IActionResult> Get([FromQuery] int id)
    {
        return Ok(await _mediator.Send(new GetOrderQuery(id)));
    }
}
