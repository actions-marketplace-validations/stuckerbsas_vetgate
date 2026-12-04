using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

namespace Directory;

public class GroupFinder
{
    private static string BuildFilter(string group) => "(&(objectCategory=group)(cn=" + group + "))";

    public SearchResult? Find(DirectoryEntry root, [FromQuery] string group)
    {
        var s = new DirectorySearcher(root);
        s.Filter = BuildFilter(group);
        return s.FindOne();
    }
}
