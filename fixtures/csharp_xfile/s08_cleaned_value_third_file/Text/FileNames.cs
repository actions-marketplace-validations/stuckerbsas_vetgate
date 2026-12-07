namespace Shop.Text;

public static class FileNames
{
    public static string LeafOnly(string value)
    {
        return Path.GetFileName(value);
    }
}
