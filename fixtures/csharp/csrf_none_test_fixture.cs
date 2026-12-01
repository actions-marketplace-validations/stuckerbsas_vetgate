// FIXTURE-RULES: CSRF_MISSING
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

// No antiforgery anywhere in the project: reported at low severity.
public class CartController : Controller
{
    [HttpPost] // EXPECT: CSRF_MISSING
    public IActionResult Add(int productId)
    {
        return RedirectToAction("Index");
    }

    [HttpDelete("cart/{id}")] // EXPECT: CSRF_MISSING
    public IActionResult Remove(int id)
    {
        return Ok();
    }
}
