using Microsoft.AspNetCore.Mvc;

namespace Auth.Controllers;

public class SsoController : Controller
{
    [HttpGet]
    public IActionResult Start(string state)
    {
        return Redirect("https://login.example.com/authorize?state=" + Uri.EscapeDataString(state));
    }
}
