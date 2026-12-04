namespace Integrations;

public class OpenAiOptions
{
    public string ApiKey { get; init; } = Environment.GetEnvironmentVariable("OPENAI_API_KEY") ?? "";
    public string Model { get; init; } = "gpt-4o-mini";
    public string Prefix => "sk-";

    public bool LooksValid() => ApiKey.StartsWith(Prefix) && ApiKey.Length > 20;
}
