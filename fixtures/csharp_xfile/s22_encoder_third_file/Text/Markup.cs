using System.Net;

namespace Shop.Text;

public static class Markup
{
    public static string Safe(string value) => WebUtility.HtmlEncode(value);
}
