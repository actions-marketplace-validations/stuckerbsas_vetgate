using Newtonsoft.Json;

namespace Messaging;

public class MessageReader
{
    private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings
    {
        TypeNameHandling = TypeNameHandling.Auto,
        NullValueHandling = NullValueHandling.Ignore
    };

    public object? Read(string json) => JsonConvert.DeserializeObject(json, Settings);
}
