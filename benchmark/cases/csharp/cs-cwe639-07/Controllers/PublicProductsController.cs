using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

[AllowAnonymous]
[ApiController]
public class PublicProductsController : ControllerBase
{
    private readonly ShopDb _db;
    public PublicProductsController(ShopDb db) { _db = db; }

    [HttpGet("/public/products/{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var p = await _db.Products.FindAsync(id);
        return p == null ? NotFound() : Ok(p);
    }
}
