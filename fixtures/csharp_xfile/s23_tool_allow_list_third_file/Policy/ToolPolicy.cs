namespace Shop.Policy;

public static class ToolPolicy
{
    private static readonly Dictionary<string, string> Known = new()
    {
        ["thumb"] = "/usr/bin/thumbnailer",
        ["probe"] = "/usr/bin/mediaprobe"
    };

    public static string Resolve(string key)
    {
        return Known.TryGetValue(key, out var exe) ? exe : "/usr/bin/true";
    }
}
