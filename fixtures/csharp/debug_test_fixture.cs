// FIXTURE-RULES: DEBUG_CONSOLE_OUTPUT, SECURITY_BYPASS_TODO, TEST_STUB_LEAK
using System;
using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace VetGate.Fixtures;

public sealed class DebugVariants
{
    private readonly ILogger<DebugVariants> _log;

    public DebugVariants(ILogger<DebugVariants> log) => _log = log;

    // 1. VULNERABLE: leftover console / debug / trace output
    public void Process(string payload)
    {
        Console.WriteLine($"payload={payload}"); // EXPECT: DEBUG_CONSOLE_OUTPUT
        Debug.WriteLine("got here"); // EXPECT: DEBUG_CONSOLE_OUTPUT
        Trace.WriteLine(payload); // EXPECT: DEBUG_CONSOLE_OUTPUT
    }

    // 2. VULNERABLE: pending-work marker next to a skipped check
    public bool CanAccess(string userId)
    {
        // TODO: re-enable auth check before release // EXPECT: SECURITY_BYPASS_TODO
        return true;
    }

    // 3. VULNERABLE: hardcoded bypass / admin flags
    public void Configure(Options options)
    {
        var skipAuth = true; // EXPECT: SECURITY_BYPASS_TODO
        options.IsAdmin = true; // EXPECT: SECURITY_BYPASS_TODO
    }

    // 4. VULNERABLE: placeholder credentials and sequential test GUID
    public void Connect()
    {
        var password = "changeme"; // EXPECT: TEST_STUB_LEAK
        var apiKey = "test-key"; // EXPECT: TEST_STUB_LEAK
        var tenantId = "00000000-0000-0000-0000-000000000001"; // EXPECT: TEST_STUB_LEAK
    }

    // 5. SAFE: structured logging, neutral TODO, flags set to false, real config lookup
    public void SafeStuff(Options options, Func<string, string> config)
    {
        _log.LogInformation("Processing {Id}", options.Id);
        // TODO: rename this method for clarity
        options.IsAdmin = false;
        var password = config("Db:Password");
        var isAdmin = options.Roles.Contains("admin");
    }

    public sealed class Options
    {
        public bool IsAdmin { get; set; }
        public string Id { get; set; } = "";
        public string[] Roles { get; set; } = Array.Empty<string>();
    }
}

// 6. VULNERABLE: test double inside a production assembly
public sealed class FakeEmailSender // EXPECT: TEST_STUB_LEAK
{
    public void Send(string to) { }
}
