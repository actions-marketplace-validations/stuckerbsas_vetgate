using Microsoft.AspNetCore.Mvc;

namespace Orders.Controllers;

[ApiController]
public class LookupController : ControllerBase
{
    private readonly ICustomerRepo _repo;
    public LookupController(ICustomerRepo repo) { _repo = repo; }

    [HttpGet("/customers/{id}")]
    public async Task<IActionResult> Get(int id)
    {
        try
        {
            return Ok(await _repo.Get(id));
        }
        catch (Exception ex)
        {
            return BadRequest(ex.Message);
        }
    }
}
