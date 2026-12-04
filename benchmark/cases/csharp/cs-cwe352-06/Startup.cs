using Microsoft.AspNetCore.Mvc;
public class Startup {
    public void ConfigureServices(IServiceCollection s) {
        s.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
    }
}
public class NotesController : Controller {
    [HttpPost]
    public IActionResult Save(Note n) { return Ok(); }
}
