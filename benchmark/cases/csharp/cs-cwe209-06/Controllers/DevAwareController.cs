using Microsoft.AspNetCore.Mvc;

namespace Orders.Controllers;

[ApiController]
public class DevAwareController : ControllerBase
{
    private readonly IWebHostEnvironment _env;
    private readonly IOrderService _svc;
    public DevAwareController(IWebHostEnvironment env, IOrderService svc) { _env = env; _svc = svc; }

    [HttpGet("/dev/orders/{id}")]
    public async Task<IActionResult> Get(int id)
    {
        try { return Ok(await _svc.Get(id)); }
        catch (Exception ex)
        {
            if (_env.IsDevelopment())
            {
                return StatusCode(500, ex.ToString());
            }
            return StatusCode(500, "error");
        }
    }
}
