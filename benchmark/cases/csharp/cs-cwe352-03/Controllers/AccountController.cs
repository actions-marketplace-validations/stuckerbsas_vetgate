using Microsoft.AspNetCore.Mvc;
public class AccountController : Controller {
    [HttpDelete]
    public IActionResult Remove(int id) {
        Db.Remove(id);
        return View("Done");
    }
}
