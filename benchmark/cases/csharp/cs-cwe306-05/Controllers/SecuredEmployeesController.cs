using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Hr.Controllers;

[Authorize(Policy = "HrStaff")]
[ApiController]
[Route("api/employees")]
public class SecuredEmployeesController : ControllerBase
{
    [HttpGet("{id:int}")]
    public IActionResult Get(int id) => Ok(new { id });

    [HttpDelete("{id:int}")]
    public IActionResult Delete(int id) => NoContent();
}
