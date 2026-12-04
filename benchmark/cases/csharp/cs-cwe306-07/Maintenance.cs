using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Fn;

public class Maintenance
{
    private readonly ILogger<Maintenance> _log;
    public Maintenance(ILogger<Maintenance> log) { _log = log; }

    [Function("NightlyCleanup")]
    public Task Run([TimerTrigger("0 0 3 * * *")] TimerInfo timer)
    {
        _log.LogInformation("cleanup tick");
        return Task.CompletedTask;
    }

    [Function("OnOrderQueued")]
    public void Handle([QueueTrigger("orders")] string msg)
    {
        _log.LogInformation("got {Len}", msg.Length);
    }
}
