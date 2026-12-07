namespace Shop.Services;

public interface IDocumentStore
{
    string Load(string name);
}

public class DocumentStore : IDocumentStore
{
    public string Load(string name)
    {
        return File.ReadAllText("/srv/docs/" + name); // EXPECT: PATH_TRAVERSAL
    }
}
