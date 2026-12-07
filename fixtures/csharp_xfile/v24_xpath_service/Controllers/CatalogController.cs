using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class CatalogController : ControllerBase
{
    private readonly ICatalogReader _catalog;

    public CatalogController(ICatalogReader catalog)
    {
        _catalog = catalog;
    }

    [HttpGet("catalog/item")]
    public IActionResult Get([FromQuery] string sku)
    {
        return Ok(_catalog.Title(sku));
    }
}
