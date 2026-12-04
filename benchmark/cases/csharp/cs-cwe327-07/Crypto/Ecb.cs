using System.Security.Cryptography;
public static class Box {
    public static byte[] Enc(byte[] key, byte[] data) {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }
}
