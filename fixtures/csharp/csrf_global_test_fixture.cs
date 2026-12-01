// FIXTURE-RULES: CSRF_MISSING
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

// The global filter lives in this file: nothing to report anywhere in it.
public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
    }
}

public class HomeController : Controller
{
    [HttpPost]
    public IActionResult Contact(ContactModel m)  // SAFE: global AutoValidateAntiforgeryToken
    {
        return View(m);
    }
}
