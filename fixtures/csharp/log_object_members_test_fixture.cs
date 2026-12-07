// FIXTURE-RULES: LOG_SENSITIVE_DATA
using System;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Serilog;

namespace VetGate.Fixtures.LogObjectMembers;

public sealed record SignIn(string Email, string Password);

public sealed class Settings
{
    public string Name { get; set; } = "";
    public string ClientSecret { get; set; } = "";
}

public sealed record Profile(string Email, string PasswordHash, int Visits);

public sealed class Audit
{
    private readonly Serilog.ILogger _log = Log.Logger;
    private readonly ILogger<Audit> _logger;

    public Audit(ILogger<Audit> logger) { _logger = logger; }

    // The whole object goes to the sink, so the password member goes with it.
    public void Destructured(SignIn request)
    {
        _log.Information("Sign-in {@Request}", request); // EXPECT: LOG_SENSITIVE_DATA
    }

    // An object-typed parameter: the same-file caller says what it really is.
    public void Entry(SignIn request) { Write("start", request); }

    private void Write(string stage, object payload)
    {
        _log.Information("Sign-in {Stage} {@Payload}", stage, payload); // EXPECT: LOG_SENSITIVE_DATA
    }

    public void Serialized(Settings settings)
    {
        _logger.LogInformation("Settings {Json}", JsonSerializer.Serialize(settings)); // EXPECT: LOG_SENSITIVE_DATA
    }

    // Logging only the safe members, a hash member, a plain class without destructuring, or a redacted copy.
    public void Fine(SignIn request, Profile profile, Settings settings)
    {
        _log.Information("Sign-in for {Email}", request.Email);
        _log.Information("Profile {@Profile}", profile);
        _log.Information("Settings {Settings}", settings);
        var safe = Redact(settings);
        _logger.LogInformation("Settings {Json}", JsonSerializer.Serialize(safe));
    }

    private static Settings Redact(Settings s) => new() { Name = s.Name, ClientSecret = "***" };

    // A secret renamed or folded into a string before it is logged is still the secret.
    public void Renamed(SignIn request)
    {
        var shown = request.Password;
        _logger.LogInformation("value {V}", shown); // EXPECT: LOG_SENSITIVE_DATA
        var line = "sign-in " + request.Email + " " + request.Password;
        _logger.LogInformation("{Line}", line); // EXPECT: LOG_SENSITIVE_DATA
    }

    public void Derived(SignIn request)
    {
        var length = request.Password.Length;
        var email = request.Email;
        _logger.LogInformation("password has {N} characters for {E}", length, email);
    }
}

public sealed class Pending
{
    public string Code { get; set; } = "";
    public string Secret { get; set; } = "";
}

public sealed class Queue
{
    private readonly System.Collections.Generic.Dictionary<string, Pending> _items = new();
    private readonly ILogger<Queue> _logger;
    public Queue(ILogger<Queue> logger) { _logger = logger; }

    public void Add(Pending p) { _items[p.Code] = p; }

    // The container holds an object with a secret member; its public Code is not the secret.
    public void Expire()
    {
        foreach (var (_, item) in _items)
        {
            var code = item.Code;
            _logger.LogDebug("Removing {Code}", code);
        }
    }
}
