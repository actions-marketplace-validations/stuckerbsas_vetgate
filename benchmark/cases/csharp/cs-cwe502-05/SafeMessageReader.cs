using Newtonsoft.Json;

namespace Messaging;

public class SafeMessageReader
{
    private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings
    {
        TypeNameHandling = TypeNameHandling.None,
        MissingMemberHandling = MissingMemberHandling.Error
    };

    public Envelope? Read(string json) => JsonConvert.DeserializeObject<Envelope>(json, Settings);
}

public record Envelope(string Id, string Body);
