using System.Security.Cryptography;

namespace Storage;

public class Vault
{
    private readonly byte[] _key;
    private readonly byte[] _iv;
    public Vault(byte[] key, byte[] iv) { _key = key; _iv = iv; }

    public byte[] Encrypt(byte[] data)
    {
        using var des = DES.Create();
        des.Key = _key;
        des.IV = _iv;
        using var enc = des.CreateEncryptor();
        return enc.TransformFinalBlock(data, 0, data.Length);
    }
}
