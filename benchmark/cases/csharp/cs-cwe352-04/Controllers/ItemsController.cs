using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/[controller]")]
public class ItemsController : ControllerBase {
    [HttpPost]
    public ActionResult<Item> Create([FromBody] Item i) => Ok(i);
}
