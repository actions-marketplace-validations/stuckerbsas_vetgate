// FIXTURE-RULES: PAID_API_UNBOUNDED, SELF_RECURSION
using OpenAI;
using System.Net.Http;

public class Geo
{
    private readonly HttpClient _http;
    private readonly ChatClient _chat;

    public async Task All(List<string> addresses)
    {
        foreach (var a in addresses)
        {
            await _http.GetAsync($"https://maps.googleapis.com/maps/api/geocode/json?address={a}"); // EXPECT: PAID_API_UNBOUNDED
        }
        var r = addresses.Select(a => _chat.CompleteChatAsync(a)); // EXPECT: PAID_API_UNBOUNDED
    }

    public Task One(string text) => _chat.CompleteChatAsync(text); // SAFE: single call

    public int Depth(Node n)
    {
        if (n == null) return 0;
        return 1 + Depth(n.Left); // EXPECT: SELF_RECURSION
    }

    public int Depth(Node n, int max) => Depth(n); // SAFE: overload, not self
}
