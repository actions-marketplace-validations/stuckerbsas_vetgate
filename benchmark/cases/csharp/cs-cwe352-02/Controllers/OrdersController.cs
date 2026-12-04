using Microsoft.AspNetCore.Mvc;
public class OrdersController : Controller {
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Create(OrderModel m) { return Ok(); }
    [HttpPost]
    public IActionResult Cancel(int id) {
        _svc.Cancel(id);
        return RedirectToAction("List");
    }
    private readonly IOrderSvc _svc;
}
