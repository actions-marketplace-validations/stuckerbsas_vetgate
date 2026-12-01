// FIXTURE-RULES: CSRF_MISSING
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

// Mixed controller: one action validates, so the others are inconsistent (medium).
public class AccountController : Controller
{
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Update(ProfileModel model)
    {
        return View(model);
    }

    [HttpPost] // EXPECT: CSRF_MISSING
    public IActionResult Delete(int id)
    {
        return RedirectToAction("Index");
    }

    [HttpPost]
    [IgnoreAntiforgeryToken]
    public IActionResult Preview(ProfileModel model)  // SAFE: explicitly ignored
    {
        return View(model);
    }

    [HttpPost]
    public async Task<IActionResult> Import([FromBody] ImportModel model)  // SAFE: JSON body, not a form post
    {
        return Ok();
    }

    [HttpPost]
    public IActionResult Manual()  // SAFE: validates by hand
    {
        _antiforgery.ValidateRequestAsync(HttpContext).Wait();
        return View();
    }

    [HttpPost("webhook")]
    public IActionResult Webhook()  // SAFE: provider callback
    {
        return Ok();
    }

    [HttpGet]
    public IActionResult Index()  // SAFE: not state changing
    {
        return View();
    }
}

// Whole-class protection
[ValidateAntiForgeryToken]
public class SettingsController : Controller
{
    [HttpPost]
    public IActionResult Save(SettingsModel m)  // SAFE: class-level attribute
    {
        return View(m);
    }
}

// API controllers do not use cookie forms
[ApiController]
[Route("api/orders")]
public class OrdersApiController : ControllerBase
{
    [HttpPost]
    public IActionResult Create(OrderDto dto)  // SAFE: ApiController
    {
        return Ok();
    }
}
