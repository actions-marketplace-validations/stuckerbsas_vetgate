using Microsoft.Extensions.Logging;

namespace Integrations;

public class StripeGateway
{
    private readonly ILogger _log;
    private readonly string _apiKey;
    public StripeGateway(ILogger<StripeGateway> log, string apiKey) { _log = log; _apiKey = apiKey; }

    public void Init()
    {
        _log.LogDebug($"Initializing gateway with key {_apiKey}");
    }
}
