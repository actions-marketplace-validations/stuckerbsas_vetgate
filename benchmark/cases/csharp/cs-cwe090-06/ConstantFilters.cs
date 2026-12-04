using System.DirectoryServices;

namespace Directory;

public class ConstantFilters
{
    public IEnumerable<string> AllAdmins(DirectoryEntry root)
    {
        var s = new DirectorySearcher(root) { Filter = "(&(objectClass=user)(memberOf=CN=Admins,DC=corp,DC=local))" };
        foreach (SearchResult r in s.FindAll()) yield return r.Path;
    }
}
