namespace Shop.Services;

public interface IThemeStore
{
    string ReadCss(string name);
}

public class ThemeStore : IThemeStore
{
    public string ReadCss(string name)
    {
        return File.ReadAllText($"/srv/themes/{name}.css"); // EXPECT: PATH_TRAVERSAL
    }
}
