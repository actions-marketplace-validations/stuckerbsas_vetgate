using Microsoft.AspNetCore.Mvc;
namespace Shop.Controllers {
public class ProfileController : Controller {
    private readonly IUserService _users;
    public ProfileController(IUserService u) { _users = u; }
    [HttpGet] public IActionResult Edit() => View();
    [HttpPost]
    public IActionResult Edit(ProfileModel m) {
        _users.Update(m);
        return RedirectToAction("Index");
    }
}}
