using Microsoft.AspNetCore.Mvc;
using Shop.Data;

namespace Shop.Controllers;

[ApiController]
public class OrdersController : ControllerBase
{
    private readonly IOrderQueries _queries;

    public OrdersController(IOrderQueries queries)
    {
        _queries = queries;
    }

    [HttpGet("orders")]
    public async Task<IActionResult> List([FromQuery] string? term, [FromQuery] string? sort)
    {
        var order = SortSpec.From(sort);
        return Ok(await _queries.ListAsync(term, order));
    }
}
