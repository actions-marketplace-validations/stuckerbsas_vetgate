namespace Shop.Services;

public class ZipService : FileServiceBase
{
    public string Pack(string folder)
    {
        return Listing(folder).Length.ToString();
    }
}
