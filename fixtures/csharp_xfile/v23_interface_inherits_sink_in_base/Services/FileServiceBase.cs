namespace Shop.Services;

public abstract class FileServiceBase
{
    protected string[] Listing(string folder)
    {
        return Directory.GetFiles("/srv/data/" + folder); // EXPECT: PATH_TRAVERSAL
    }
}
