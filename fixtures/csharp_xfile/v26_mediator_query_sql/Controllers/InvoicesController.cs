using MediatR;
using Microsoft.AspNetCore.Mvc;
using Shop.Queries;

namespace Shop.Controllers;

[ApiController]
public class InvoicesController : ControllerBase
{
    private readonly IMediator _mediator;

    public InvoicesController(IMediator mediator)
    {
        _mediator = mediator;
    }

    [HttpGet("invoices")]
    public async Task<IActionResult> Get([FromQuery] string number)
    {
        var query = new FindInvoiceQuery { Number = number };
        return Ok(await _mediator.Send(query));
    }
}
