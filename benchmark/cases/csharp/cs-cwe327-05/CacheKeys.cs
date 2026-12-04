using System.Security.Cryptography;
using System.Text;

namespace Caching;

public static class CacheKeys
{
    public static string ForQuery(string query)
    {
        var h = SHA1.HashData(Encoding.UTF8.GetBytes(query));
        return "q:" + Convert.ToHexString(h)[..16];
    }

    public static string Thumbprint(byte[] cert) => Convert.ToHexString(SHA1.HashData(cert));
    public static string Checksum(Stream s) { using var m = MD5.Create(); return Convert.ToHexString(m.ComputeHash(s)); }
}
