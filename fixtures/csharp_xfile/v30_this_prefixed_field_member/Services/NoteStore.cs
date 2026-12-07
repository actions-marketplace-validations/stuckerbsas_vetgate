namespace Shop.Services;

public class NoteStore
{
    public string Read(string name)
    {
        return File.ReadAllText("/srv/notes/" + name); // EXPECT: PATH_TRAVERSAL
    }
}
