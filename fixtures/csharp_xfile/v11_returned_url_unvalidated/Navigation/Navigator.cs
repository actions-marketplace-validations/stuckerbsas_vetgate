namespace Shop.Navigation;

public class Navigator
{
    public string Normalize(string url)
    {
        return url.Trim().Replace(" ", "%20");
    }
}
