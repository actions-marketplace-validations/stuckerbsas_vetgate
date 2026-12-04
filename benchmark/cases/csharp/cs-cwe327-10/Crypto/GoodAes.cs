using System.Security.Cryptography;
public static class Box {
    public static byte[] Enc(byte[] key, byte[] data) {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.GenerateIV();
        var iv = aes.IV;
        var ct = aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
        return iv.Concat(ct).ToArray();
    }
}
