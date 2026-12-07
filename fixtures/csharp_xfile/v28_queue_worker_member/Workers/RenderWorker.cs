using System.Diagnostics;
using System.Threading.Channels;
using Shop.Jobs;

namespace Shop.Workers;

public class RenderWorker : BackgroundService
{
    private readonly ChannelReader<RenderJob> _reader;

    public RenderWorker(Channel<RenderJob> channel)
    {
        _reader = channel.Reader;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var job in _reader.ReadAllAsync(stoppingToken))
        {
            Render(job);
        }
    }

    private void Render(RenderJob job)
    {
        var command = $"render --in /srv/in/{job.StoredName} --label '{job.Caption}' --width {job.Width}";
        Process.Start("/bin/sh", new[] { "-c", command }); // EXPECT: CMD_INJ
    }
}
