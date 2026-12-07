namespace Shop.Services;

public class ImportService
{
    private readonly Unpacker _unpacker;

    public ImportService(Unpacker unpacker)
    {
        _unpacker = unpacker;
    }

    public void Run(string archiveName)
    {
        _unpacker.Extract(archiveName.Trim());
    }
}
