using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
public class CustomersController : ControllerBase
{
    private readonly IRepository<Customer> _repo;

    public CustomersController(IRepository<Customer> repo)
    {
        _repo = repo;
    }

    [HttpGet("customers")]
    public async Task<IActionResult> Get([FromQuery] string city)
    {
        return Ok(await _repo.WhereCityAsync(city));
    }
}
