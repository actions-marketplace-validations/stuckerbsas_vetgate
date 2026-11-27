namespace VetGate.Fixtures;

public sealed class SecretVariantsSample
{
    // 1. Google API key pattern
    public const string SampleGoogleKey = "AIzaSyDummyTestKeyNotReal12345678901234"; // EXPECT: HARDCODED_SECRET

    // 2. GitHub PAT pattern
    public const string SampleGithubToken = "ghp_0123456789abcdef0123456789abcdef0123"; // EXPECT: HARDCODED_SECRET

    // 3. Embedded private key (header + key material; dummy bytes)
    public const string SamplePem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n-----END RSA PRIVATE KEY-----"; // EXPECT: HARDCODED_SECRET

    // 3b. Safe: header only (PEM writer / format string), and an explicitly fake header
    public const string PemHeaderOnly = "-----BEGIN RSA PRIVATE KEY-----";
    public const string FakePem = "-----BEGIN FAKE RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun";

    // 4. Connection string with Password value
    public const string SampleConnStr = "Server=localhost;Database=app;User Id=sa;Password=MyTestPass123!;"; // EXPECT: HARDCODED_SECRET

    // 5. Safe: placeholder / config reference
    public const string SafePlaceholder = "Server=localhost;Database=app;User Id=sa;Password=required;";
}
// FIXTURE-RULES: HARDCODED_SECRET
