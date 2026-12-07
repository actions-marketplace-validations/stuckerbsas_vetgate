namespace Shop.Extensions;

public static class StringExtensions
{
    public static string ToStoragePath(this string name, string root)
    {
        return Path.Combine(root, name.Trim());
    }

    public static string Slug(this string value)
    {
        return value.ToLowerInvariant().Replace(' ', '-');
    }
}
