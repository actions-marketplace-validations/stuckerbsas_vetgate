namespace Shop.Services;

public class EchoStore
{
    public void Keep(string name)
    {
        File.WriteAllText("/srv/echo/" + name, "x"); // EXPECT: PATH_TRAVERSAL
    }
}
