namespace Shop.Storage;

public class ReportStore
{
    public string Read(string fullPath)
    {
        return File.ReadAllText(fullPath);
    }
}
