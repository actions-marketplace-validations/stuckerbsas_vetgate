namespace Shop.Services;

public class NoteStore
{
    public string Load(string title)
    {
        return File.ReadAllText("/srv/notes/" + title + ".md");
    }
}
