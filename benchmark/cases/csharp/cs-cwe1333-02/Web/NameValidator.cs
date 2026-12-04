using System.Text.RegularExpressions;
public class NameController : Controller {
    private static readonly Regex NameRx = new Regex(@"^(\w+\s?)*$");
    public IActionResult Check() {
        var name = Request.Form["name"];
        return NameRx.IsMatch(name) ? Ok() : BadRequest();
    }
}
