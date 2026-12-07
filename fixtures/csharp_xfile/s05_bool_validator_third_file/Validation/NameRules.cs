using System.Text.RegularExpressions;

namespace Shop.Validation;

public class NameRules
{
    private static readonly Regex Plain = new("^[a-zA-Z0-9_-]{1,40}$");

    public bool IsPlainName(string value)
    {
        return Plain.IsMatch(value);
    }
}
