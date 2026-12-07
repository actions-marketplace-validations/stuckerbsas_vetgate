namespace Shop.Storage;

public class SafeLocations
{
    private readonly string _root = Path.GetFullPath("/srv/exports");

    public string Resolve(string name)
    {
        var full = Path.GetFullPath(Path.Combine(_root, name));
        if (!full.StartsWith(_root + Path.DirectorySeparatorChar))
        {
            throw new InvalidOperationException("outside of the export folder");
        }
        return full;
    }
}
