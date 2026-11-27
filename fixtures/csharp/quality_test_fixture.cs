// FIXTURE-RULES: ASYNC_NO_TRY_CATCH, EMPTY_CATCH_BLOCK
using System;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace VetGate.Fixtures;

public sealed class QualityVariants
{
    private readonly HttpClient _http = new();

    // 1. LOW: async without local error boundary
    public async Task<string> FetchAsync(string url) // EXPECT: ASYNC_NO_TRY_CATCH
    {
        return await _http.GetStringAsync(url);
    }

    // 2. LOW: swallowed exception
    public void SwallowAll()
    {
        try
        {
            File.Delete("tmp.txt");
        }
        catch (Exception) // EXPECT: EMPTY_CATCH_BLOCK
        {
        }
    }

    // 3. LOW: bare catch, swallowed
    public void SwallowBare()
    {
        try { File.Delete("tmp2.txt"); }
        catch { } // EXPECT: EMPTY_CATCH_BLOCK
    }

    // 4. SAFE: async with try/catch
    public async Task<string?> SafeFetchAsync(string url)
    {
        try
        {
            return await _http.GetStringAsync(url);
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return null;
        }
    }

    // 5. SAFE: catch with an explaining comment (intentional ignore)
    public void IntentionalIgnore()
    {
        try { File.Delete("lock"); }
        catch (IOException)
        {
            // Best-effort cleanup: the lock file may already be gone.
        }
    }

    // 6. SAFE: async that throws explicitly (explicit boundary)
    public async Task GuardedAsync(string? id)
    {
        if (id is null) throw new ArgumentNullException(nameof(id));
        await Task.Delay(1);
    }
}
