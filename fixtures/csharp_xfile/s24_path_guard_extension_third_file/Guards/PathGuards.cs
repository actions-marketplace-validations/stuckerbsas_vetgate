namespace Shop.Guards;

public static class PathGuards
{
    private const string Root = "/srv/reports";

    public static string UnderReports(this string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("outside root");
        }
        return full;
    }
}
