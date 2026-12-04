using System.Text.Json;

namespace Sessions;

public class JsonSessionStore
{
    private static readonly JsonSerializerOptions Opts = new() { PropertyNameCaseInsensitive = true };

    public SessionData? Restore(byte[] blob) => JsonSerializer.Deserialize<SessionData>(blob, Opts);
}

public class SessionData
{
    public string UserId { get; set; } = "";
    public DateTime Expires { get; set; }
}
