namespace Shop.Sorting;

public static class SortColumns
{
    private static readonly Dictionary<string, string> Allowed = new()
    {
        ["price"] = "Price",
        ["name"] = "Name",
        ["added"] = "CreatedAt"
    };

    public static string Resolve(string key)
    {
        return Allowed.TryGetValue(key, out var column) ? column : "Name";
    }
}
