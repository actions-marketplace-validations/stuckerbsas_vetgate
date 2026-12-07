namespace Shop.Views;

public class BannerBuilder
{
    public string Build(string greeting)
    {
        return "<div class=\"banner\">" + greeting + "</div>";
    }
}
