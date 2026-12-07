using System.Text.RegularExpressions;

namespace Shop.Services;

public interface IPageStore
{
    string Html(string slug);
}

public class PageStore : IPageStore
{
    public string Html(string slug)
    {
        if (!Regex.IsMatch(slug, "^[a-z0-9-]+$"))
        {
            throw new ArgumentException("bad slug");
        }
        return File.ReadAllText("/srv/pages/" + slug + ".html");
    }
}
