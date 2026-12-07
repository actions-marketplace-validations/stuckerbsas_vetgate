namespace Shop.Services;

public interface IAttachmentStore
{
    string Read(string name);
}

public class AttachmentStore : IAttachmentStore
{
    public string Read(string name)
    {
        return File.ReadAllText(Path.Combine("/srv/attachments", name));
    }
}
