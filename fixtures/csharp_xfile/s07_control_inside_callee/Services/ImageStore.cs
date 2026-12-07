namespace Shop.Services;

public interface IImageStore
{
    byte[] Bytes(string name);
}

public class ImageStore : IImageStore
{
    private readonly string _root = "/srv/images";

    public byte[] Bytes(string name)
    {
        var safeName = Path.GetFileName(name);
        return File.ReadAllBytes(Path.Combine(_root, safeName));
    }
}
