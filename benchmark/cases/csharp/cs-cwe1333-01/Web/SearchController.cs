using System.Text.RegularExpressions;
public class SearchController : Controller {
    public IActionResult Find() {
        var q = Request.Query["q"].ToString();
        if (Regex.IsMatch(q, "^(a+)+$")) {
            return Ok();
        }
        return BadRequest();
    }
}
