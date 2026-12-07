namespace Shop.Services;

public class LogReader
{
    public string Open(string file)
    {
        using var stream = new FileStream("/var/log/shop/" + file, FileMode.Open); // EXPECT: PATH_TRAVERSAL
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
