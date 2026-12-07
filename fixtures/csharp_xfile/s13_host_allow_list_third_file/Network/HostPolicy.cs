namespace Shop.Network;

public class HostPolicy
{
    private static readonly HashSet<string> Hosts = new() { "api.partner.example", "cdn.partner.example" };

    public bool AllowsHost(string host)
    {
        return Hosts.Contains(host);
    }
}
