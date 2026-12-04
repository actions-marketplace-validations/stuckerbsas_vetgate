using Microsoft.AspNetCore.Mvc;
public class CartController : Controller {
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Add(int id) { return RedirectToAction("Index"); }
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Remove(int id) { return RedirectToAction("Index"); }
}
