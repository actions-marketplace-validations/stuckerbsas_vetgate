using System.DirectoryServices;

namespace Shop.Services;

public interface IUserDirectory
{
    string? Lookup(string login);
}

public class UserDirectory : IUserDirectory
{
    public string? Lookup(string login)
    {
        using var searcher = new DirectorySearcher(new DirectoryEntry("LDAP://corp"));
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" + login + "))"; // EXPECT: LDAP_INJ
        return searcher.FindOne()?.Path;
    }
}
