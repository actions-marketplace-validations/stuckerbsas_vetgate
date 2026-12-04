using Microsoft.AspNetCore.Mvc;

namespace Mail.Controllers;

public class TemplateLoaderController : Controller
{
    private static string Load(string p)
    {
        using var reader = new StreamReader(p);
        return reader.ReadToEnd();
    }

    [HttpPost]
    public IActionResult Render()
    {
        var tpl = Request.Form["template"].ToString();
        var body = Load("templates/" + tpl);
        return Content(body);
    }
}
