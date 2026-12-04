using Microsoft.AspNetCore.Mvc;

namespace Orders.Controllers;

public class FormatterController : Controller
{
    private static string Describe(Exception ex) => ex.GetType().Name + ": " + ex.Message;

    public void Record(Exception ex, ILogger log)
    {
        var text = Describe(ex) + ex.StackTrace;
        log.LogError(text);
    }

    [HttpGet]
    public IActionResult Run()
    {
        try { return Ok(1); }
        catch (Exception ex)
        {
            Record(ex, HttpContext.RequestServices.GetRequiredService<ILogger<FormatterController>>());
            return StatusCode(500, "Something went wrong");
        }
    }
}
