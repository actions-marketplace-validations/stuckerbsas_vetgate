using System.Text.RegularExpressions;
public class SafeController : Controller {
    private static readonly Regex Rx = new Regex(@"^(\w+\s?)*$", RegexOptions.None, TimeSpan.FromMilliseconds(100));
    public IActionResult Check() {
        var name = Request.Form["name"];
        return Rx.IsMatch(name) ? Ok() : BadRequest();
    }
}
