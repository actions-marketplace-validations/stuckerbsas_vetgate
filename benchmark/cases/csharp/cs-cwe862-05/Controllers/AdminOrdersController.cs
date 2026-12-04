using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Admin.Controllers;

[Authorize(Roles = "Admin")]
public class AdminOrdersController : Controller
{
    public IActionResult Index() => View();
}
