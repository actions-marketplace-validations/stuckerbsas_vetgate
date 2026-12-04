using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Admin.Controllers;

[Authorize]
public class AdminUsersController : Controller
{
    private readonly AppDb _db;
    public AdminUsersController(AppDb db) { _db = db; }

    public IActionResult Index() => View(_db.Users.ToList());

    [HttpPost]
    public IActionResult Lock(int id)
    {
        var u = _db.Users.Find(id);
        u!.Locked = true;
        _db.SaveChanges();
        return RedirectToAction("Index");
    }
}
