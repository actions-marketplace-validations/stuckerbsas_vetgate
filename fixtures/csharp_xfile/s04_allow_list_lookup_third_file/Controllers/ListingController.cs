using Microsoft.AspNetCore.Mvc;
using Shop.Sorting;

namespace Shop.Controllers;

[ApiController]
public class ListingController : ControllerBase
{
    private readonly IListingRepository _listing;

    public ListingController(IListingRepository listing)
    {
        _listing = listing;
    }

    [HttpGet("listing")]
    public async Task<IActionResult> Get([FromQuery] string sort)
    {
        var column = SortColumns.Resolve(sort);
        return Ok(await _listing.PageAsync(column));
    }
}
