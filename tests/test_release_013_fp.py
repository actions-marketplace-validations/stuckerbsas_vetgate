"""0.13.0 release gate: two false positives on the private .NET calibration target, as minimal cases."""
import tempfile
from pathlib import Path

from vetgate.languages import csharp


def findings(code: str, rule: str):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "C.cs"
        p.write_text(code, encoding="utf-8")
        out, _ = csharp.analyze(p, p.read_bytes(), ["security"], {})
        return [f for f in out if f["rule"] == rule]


FS_HELPER = """class Runner {
    Db _db;
    internal static FormattableString Q(Guid orgId, string[] targets) => $@"SELECT * FROM scans x
WHERE x.organization_id = {orgId} AND x.target = ANY({targets})";
    async Task<object> Read(Guid orgId, string[] targets) => await _db.Database.SqlQuery<Row>(Q(orgId, targets)).ToListAsync();
}
"""
FS_LOCAL = """class Runner {
    Db _db;
    object Read(string name) { FormattableString q = $"SELECT * FROM u WHERE n = {name}"; return _db.Database.SqlQuery<Row>(q); }
}
"""
STRING_HELPER = """class Runner {
    Db _db;
    static string Q(string name) => "SELECT * FROM u WHERE n = '" + name + "'";
    object Read(string name) => _db.Database.ExecuteSqlRaw(Q(name));
}
"""


def test_formattablestring_helper_and_local_are_parameterized():
    assert findings(FS_HELPER, "SQL_INJ") == []
    assert findings(FS_LOCAL, "SQL_INJ") == []


def test_string_helper_into_raw_api_still_reported():
    assert findings(STRING_HELPER, "SQL_INJ")


SSL = """class C {
    void Check(string host) {
        using var tcp = new System.Net.Sockets.TcpClient();
        tcp.Connect(HOST, 636);
        using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        ssl.AuthenticateAsClient("x");
    }
}
"""


def sev(code):
    return [f["severity"] for f in findings(code, "CERT_VALIDATION_DISABLED")]


def test_sslstream_accept_all_on_loopback_is_low():
    assert sev(SSL.replace("tcp.Connect(HOST", 'tcp.ConnectAsync("127.0.0.1"')) == ["low"]
    assert sev(SSL.replace("tcp.Connect(HOST", "tcp.Connect(System.Net.IPAddress.Loopback")) == ["low"]


def test_sslstream_accept_all_on_remote_host_stays_high():
    assert sev(SSL.replace("HOST", "host")) == ["high"]
    assert sev(SSL.replace("tcp.Connect(HOST", 'tcp.Connect("10.0.0.5"')) == ["high"]
    mixed = SSL.replace("tcp.Connect(HOST, 636);", 'tcp.Connect("localhost", 1); tcp.Connect(host, 636);')
    assert sev(mixed) == ["high"]
