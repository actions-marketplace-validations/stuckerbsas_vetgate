using System.Text.RegularExpressions;

namespace Text;

public class Slugger
{
    public string Slug(string title)
    {
        var s = Regex.Replace(title.ToLowerInvariant(), @"[^a-z0-9]+", "-");
        return Regex.Replace(s, "^-+|-+$", "");
    }
}
