namespace Shop.Services;

public interface IFileStore
{
    string Read(string name);
}

public class FileStore : IFileStore
{
    private readonly string _root = "/srv/data";

    public string Read(string name)
    {
        var full = Path.Combine(_root, name);
        return File.ReadAllText(full); // EXPECT: PATH_TRAVERSAL
    }
}
