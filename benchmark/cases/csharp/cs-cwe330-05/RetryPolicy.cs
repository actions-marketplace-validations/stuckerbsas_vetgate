namespace Net;

public class RetryPolicy
{
    public async Task<T> Run<T>(Func<Task<T>> action, int attempts = 4)
    {
        for (int i = 0; ; i++)
        {
            try { return await action(); }
            catch when (i < attempts)
            {
                var jitter = Random.Shared.Next(0, 250);
                await Task.Delay(TimeSpan.FromMilliseconds(100 * Math.Pow(2, i) + jitter));
            }
        }
    }
}
