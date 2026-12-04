using Microsoft.AspNetCore.Mvc;

namespace Links.Controllers;

public class GoController : Controller
{
    public IActionResult Jump()
    {
        var dest = Request.Query["u"].ToString();
        return new RedirectResult(dest);
    }
}
