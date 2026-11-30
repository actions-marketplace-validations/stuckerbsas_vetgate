// FIXTURE-RULES: AUTH_BYPASS_PATTERN, BROAD_CATCH_SILENT_RETURN, NOT_IMPLEMENTED_STUB, GATE_BYPASS
#pragma warning disable // EXPECT: GATE_BYPASS
#pragma warning disable CS1591
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace Fixtures.Agentic
{
    public class TokenService
    {
        // ---- AUTH_BYPASS_PATTERN: vulnerable
        public bool ValidateToken(string token) // EXPECT: AUTH_BYPASS_PATTERN
        {
            return true;
        }

        public Task<bool> VerifySignatureAsync(string payload, string signature) => Task.FromResult(true); // EXPECT: AUTH_BYPASS_PATTERN

        // ---- AUTH_BYPASS_PATTERN: safe
        public bool VerifyPassword(string password, string hash)
        {
            return BCrypt.Net.BCrypt.Verify(password, hash);
        }

        public bool IsAdmin => true;

        public override bool CanConvert(Type t) => true;

        public bool CanExecute(object parameter) => true;
    }

    public class AllowAllPermissionChecker
    {
        public bool CheckPermission(string user, string action)
        {
            return true;
        }
    }

    public class ApiKeyMiddleware
    {
        private readonly RequestDelegate _next;
        public ApiKeyMiddleware(RequestDelegate next) { _next = next; }

        public async Task InvokeAsync(HttpContext context, IWebHostEnvironment env)
        {
            if (env.IsDevelopment()) // EXPECT: AUTH_BYPASS_PATTERN
            {
                await _next(context);
                return;
            }
            if (!context.Request.Headers.ContainsKey("X-Api-Key")) { context.Response.StatusCode = 401; return; }
            await _next(context);
        }

        public bool AuthorizeRequest(HttpContext context)
        {
            if (Environment.GetEnvironmentVariable("DISABLE_AUTH") == "1") // EXPECT: AUTH_BYPASS_PATTERN
            {
                return true;
            }
            return context.User.Identity?.IsAuthenticated == true;
        }
    }

    // ---- BROAD_CATCH_SILENT_RETURN
    public class Checks
    {
        public bool HasAccess(string user, string resource)
        {
            try
            {
                return _policy.Evaluate(user, resource);
            }
            catch (Exception) // EXPECT: BROAD_CATCH_SILENT_RETURN
            {
                return true;
            }
        }

        public List<string> LoadNames()
        {
            try
            {
                return _repo.Names();
            }
            catch // EXPECT: BROAD_CATCH_SILENT_RETURN
            {
                return new List<string>();
            }
        }

        public int ParsePort(string s)
        {
            try { return int.Parse(s); }
            catch (FormatException) { return 0; }
        }

        public string ReadFile(string path)
        {
            try { return System.IO.File.ReadAllText(path); }
            catch (Exception ex) { _log.LogError(ex, "read failed"); return null; }
        }

        public object Lookup(string key)
        {
            try { return _cache[key]; }
            catch (Exception)
            {
                // missing keys are expected: the cache is best effort
                return null;
            }
        }

        // ---- NOT_IMPLEMENTED_STUB
        public decimal CalculateTax(decimal amount)
        {
            throw new NotImplementedException(); // EXPECT: NOT_IMPLEMENTED_STUB
        }

        public void SendReceipt(string email) // EXPECT: NOT_IMPLEMENTED_STUB
        {
            // TODO: implement
        }

        public void Dispose() { }

        public void Unsupported() => throw new NotSupportedException();

        // ---- GATE_BYPASS
        public void Commit()
        {
            Process.Start("git", "commit --no-verify -m auto"); // EXPECT: GATE_BYPASS
            var x = Risky(); /* vetgate-ignore */ // EXPECT: GATE_BYPASS
            var y = Risky(); // vetgate-ignore -- reviewed: Risky only reads a constant
        }
    }
}
