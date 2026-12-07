// FIXTURE-RULES: SSRF
using System;
using System.Net.Http;
using System.Threading.Tasks;
using Flurl;
using Flurl.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using RestSharp;

namespace VetGate.Fixtures.SsrfStacks;

public static class SsrfStacks
{
    public static void Map(WebApplication app, HttpClient http)
    {
        // RestSharp: the client base URL or the request resource is the address.
        app.MapGet("/rest-client", async (string url) =>
        {
            var client = new RestClient(url); // EXPECT: SSRF
            return await client.ExecuteAsync(new RestRequest("status"));
        });

        app.MapGet("/rest-request", async (string url) =>
        {
            var client = new RestClient("https://api.example.test/");
            var request = new RestRequest(url); // EXPECT: SSRF
            return await client.ExecuteAsync(request);
        });

        app.MapGet("/rest-fixed", async (string id) =>
        {
            var client = new RestClient("https://api.example.test/");
            var request = new RestRequest("items/" + Uri.EscapeDataString(id));
            return await client.ExecuteAsync(request);
        });

        // Flurl: the string / Url the chain starts from.
        app.MapGet("/flurl", async (string url) =>
        {
            return await url.WithHeader("Accept", "application/json").GetJsonAsync(); // EXPECT: SSRF
        });

        app.MapGet("/flurl-fixed", async (string id) =>
        {
            return await "https://api.example.test".AppendPathSegment(id).GetJsonAsync();
        });

        // A scheme in front does not help: the user still chooses the host.
        app.MapGet("/scheme", async (string host) =>
        {
            return await http.GetStringAsync("https://" + host + "/health"); // EXPECT: SSRF
        });

        app.MapGet("/scheme-interp", async (string host) =>
        {
            return await http.GetStringAsync($"https://{host}/health"); // EXPECT: SSRF
        });

        // A fixed origin followed by request data is only a path.
        app.MapGet("/origin", async (string id) =>
        {
            return await http.GetStringAsync($"https://api.example.test/items/{id}");
        });

        app.MapGet("/origin-concat", async (string id) =>
        {
            return await http.GetStringAsync("https://api.example.test/items/" + id);
        });
    }
}
