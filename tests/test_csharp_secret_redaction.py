"""A hard-coded key must never be echoed into a finding (source, guard, sink, reason, any field)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import finalize  # noqa: E402

SECRET = "Zq9-never-print-this-key-7731"
CODE = f'''using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
public class S {{
    private const string Fallback = "{SECRET}";
    public byte[] A(byte[] d) {{ using var h = new HMACSHA256(Encoding.UTF8.GetBytes("{SECRET}")); return h.ComputeHash(d); }}
    public byte[] B(byte[] d) {{ using var h = new HMACSHA256(Encoding.UTF8.GetBytes(Fallback)); return h.ComputeHash(d); }}
    public SymmetricSecurityKey C() => new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Fallback));
    public void D(Aes aes) {{ aes.Key = Encoding.UTF8.GetBytes("{SECRET}"); }}
}}
'''


class SecretRedactionTests(unittest.TestCase):
    def test_key_literal_not_in_any_finding_field(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            fx = Path(d) / "S.cs"
            src = CODE.encode()
            fx.write_bytes(src)
            lang = languages.get("csharp")
            findings, _ = lang.analyze(fx, src, ["security"], {})
            done = finalize(fx, findings, "low", src)
        hits = [f for f in done if f["rule"] == "HARDCODED_SECRET"]
        self.assertGreaterEqual(len(hits), 3)
        self.assertNotIn(SECRET, json.dumps(hits))


if __name__ == "__main__":
    unittest.main()
