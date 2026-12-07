using System.Text.RegularExpressions;

namespace Shop.Validation;

public class InputGuard
{
    public void RequireSlug(string value)
    {
        if (!Regex.IsMatch(value, "^[a-z0-9-]+$"))
        {
            throw new ArgumentException("bad slug");
        }
    }
}
