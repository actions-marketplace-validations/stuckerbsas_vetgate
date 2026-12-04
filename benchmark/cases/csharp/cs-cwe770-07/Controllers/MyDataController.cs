using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Crm.Controllers;

[Authorize]
public class MyDataController : Controller
{
    private readonly CrmDb _db;
    public MyDataController(CrmDb db) => _db = db;

    [HttpGet]
    public IActionResult DownloadMine()
    {
        var uid = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var mine = _db.Orders.Where(o => o.OwnerId == uid).Take(1000).ToList();
        return Json(mine);
    }
}
