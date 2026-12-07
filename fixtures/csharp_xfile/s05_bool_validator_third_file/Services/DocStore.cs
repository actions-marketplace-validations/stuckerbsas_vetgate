namespace Shop.Services;

public interface IDocStore
{
    string Read(string name);
}

public class DocStore : IDocStore
{
    public string Read(string name)
    {
        return File.ReadAllText(Path.Combine("/srv/docs", name));
    }
}
