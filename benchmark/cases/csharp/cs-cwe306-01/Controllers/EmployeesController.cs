using Microsoft.AspNetCore.Mvc;

namespace Hr.Controllers;

[ApiController]
[Route("api/employees")]
public class EmployeesController : ControllerBase
{
    private readonly IEmployeeRepo _repo;
    public EmployeesController(IEmployeeRepo repo) { _repo = repo; }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var e = await _repo.Find(id);
        return e is null ? NotFound() : Ok(e);
    }
}
