namespace Shop.Ids;

public static class IdParser
{
    public static Guid Require(string text)
    {
        if (!Guid.TryParse(text, out var id))
        {
            throw new ArgumentException("not an id");
        }
        return id;
    }
}
