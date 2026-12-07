using Microsoft.AspNetCore.Mvc;
using Shop.Models;

namespace Shop.Controllers;

[ApiController]
public class CatalogController : ControllerBase
{
    private readonly ICatalogRepository _catalog;

    public CatalogController(ICatalogRepository catalog)
    {
        _catalog = catalog;
    }

    [HttpGet("catalog")]
    public async Task<IActionResult> Get([FromQuery] int page, [FromQuery] int size)
    {
        var request = new PageRequest(page, size);
        return Ok(await _catalog.PageAsync(request));
    }
}
