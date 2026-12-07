namespace Shop.Rendering;

public class BannerRenderer
{
    public string Render(string title)
    {
        return "<div class=\"banner\"><h1>" + title + "</h1></div>";
    }
}
