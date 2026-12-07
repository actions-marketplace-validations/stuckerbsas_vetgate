using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class ProductsController : ControllerBase
{
    private readonly IProductRepository _products;

    public ProductsController(IProductRepository products)
    {
        _products = products;
    }

    [HttpGet("products/search")]
    public async Task<IActionResult> Search([FromQuery] string term)
    {
        var items = await _products.SearchAsync(term);
        return Ok(items);
    }
}
