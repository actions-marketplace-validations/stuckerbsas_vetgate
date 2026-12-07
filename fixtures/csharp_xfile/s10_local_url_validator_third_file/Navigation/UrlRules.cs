namespace Shop.Navigation;

public class UrlRules
{
    public bool IsLocal(string value)
    {
        return value.StartsWith("/") && !value.StartsWith("//") && !value.StartsWith("/\\");
    }
}
