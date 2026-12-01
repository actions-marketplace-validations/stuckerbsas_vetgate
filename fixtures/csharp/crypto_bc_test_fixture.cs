// FIXTURE-RULES: WEAK_CRYPTO
using Org.BouncyCastle.Crypto.Parameters;

namespace VetGate.Fixtures;

public sealed class BouncyCastleModes
{
    public AeadParameters ShortTag(KeyParameter key, byte[] nonce)
    {
        return new AeadParameters(key, 32, nonce); // EXPECT: WEAK_CRYPTO
    }

    public AeadParameters FullTag(KeyParameter key, byte[] nonce)
    {
        return new AeadParameters(key, 128, nonce);
    }
}
