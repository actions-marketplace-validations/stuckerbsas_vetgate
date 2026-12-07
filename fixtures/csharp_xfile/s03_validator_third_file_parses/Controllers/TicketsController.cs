using Microsoft.AspNetCore.Mvc;
using Shop.Validation;

namespace Shop.Controllers;

[ApiController]
public class TicketsController : ControllerBase
{
    private readonly ITicketRepository _tickets;

    public TicketsController(ITicketRepository tickets)
    {
        _tickets = tickets;
    }

    [HttpGet("tickets")]
    public async Task<IActionResult> Get([FromQuery] string id)
    {
        var clean = TicketId.Normalize(id);
        return Ok(await _tickets.LoadAsync(clean));
    }
}
