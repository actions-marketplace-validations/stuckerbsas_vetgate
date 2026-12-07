namespace Shop.Services;

public interface IArchiveService
{
    string Read(string entry);
}

public class ArchiveService : IArchiveService
{
    public string Read(string entry)
    {
        var path = Path.Combine("/srv/archive", entry);
        return File.ReadAllText(path); // EXPECT: PATH_TRAVERSAL
    }
}
