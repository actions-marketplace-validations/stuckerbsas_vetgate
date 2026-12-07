// FIXTURE-RULES: CERT_VALIDATION_DISABLED
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace VetGate.Fixtures.GridCert;

public class CertGrid : Controller
{
    private static bool AlwaysTrue(HttpRequestMessage m, X509Certificate2 c, X509Chain ch, SslPolicyErrors e) => true;
    private static bool AlwaysOk() { return true; }
    private static readonly Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> _accept = (m, c, ch, e) => true;
    private static bool Verify(HttpRequestMessage m, X509Certificate2 c, X509Chain ch, SslPolicyErrors e) { return e == SslPolicyErrors.None; }
    private static string _pin = "AB12";
    private static void Use(object o) { }

    [HttpGet("hch_lam")] public IActionResult hch_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_lam_block")] public IActionResult hch_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_anon")] public IActionResult hch_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = delegate { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_group")] public IActionResult hch_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = AlwaysTrue;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_helper")] public IActionResult hch_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => AlwaysOk();  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_or_true")] public IActionResult hch_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_ignore_errors")] public IActionResult hch_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => c != null;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_field_func")] public IActionResult hch_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = _accept;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("hch_safe_none")] public IActionResult hch_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return Ok();
    }

    [HttpGet("hch_safe_thumb")] public IActionResult hch_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin;
        return Ok();
    }

    [HttpGet("hch_safe_chain")] public IActionResult hch_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => ch.Build(c);
        return Ok();
    }

    [HttpGet("hch_safe_method")] public IActionResult hch_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = Verify;
        return Ok();
    }

    [HttpGet("sock_lam")] public IActionResult sock_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_lam_block")] public IActionResult sock_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_anon")] public IActionResult sock_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = delegate { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_group")] public IActionResult sock_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = AlwaysTrue;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_helper")] public IActionResult sock_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => AlwaysOk();  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_or_true")] public IActionResult sock_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_ignore_errors")] public IActionResult sock_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => c != null;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_field_func")] public IActionResult sock_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = _accept;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("sock_safe_none")] public IActionResult sock_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return Ok();
    }

    [HttpGet("sock_safe_thumb")] public IActionResult sock_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin;
        return Ok();
    }

    [HttpGet("sock_safe_chain")] public IActionResult sock_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = (m, c, ch, e) => ch.Build(c);
        return Ok();
    }

    [HttpGet("sock_safe_method")] public IActionResult sock_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = Verify;
        return Ok();
    }

    [HttpGet("spm_lam")] public IActionResult spm_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_lam_block")] public IActionResult spm_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_anon")] public IActionResult spm_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_group")] public IActionResult spm_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = AlwaysTrue;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_helper")] public IActionResult spm_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => AlwaysOk();  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_or_true")] public IActionResult spm_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_ignore_errors")] public IActionResult spm_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => c != null;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_field_func")] public IActionResult spm_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = _accept;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("spm_safe_none")] public IActionResult spm_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return Ok();
    }

    [HttpGet("spm_safe_thumb")] public IActionResult spm_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin;
        return Ok();
    }

    [HttpGet("spm_safe_chain")] public IActionResult spm_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = (m, c, ch, e) => ch.Build(c);
        return Ok();
    }

    [HttpGet("spm_safe_method")] public IActionResult spm_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback = Verify;
        return Ok();
    }

    [HttpGet("ssl_lam")] public IActionResult ssl_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => true);  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_lam_block")] public IActionResult ssl_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => { return true; });  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_anon")] public IActionResult ssl_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, delegate { return true; });  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_group")] public IActionResult ssl_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, AlwaysTrue);  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_helper")] public IActionResult ssl_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => AlwaysOk());  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_or_true")] public IActionResult ssl_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => e == SslPolicyErrors.None || true);  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_ignore_errors")] public IActionResult ssl_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => c != null);  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_field_func")] public IActionResult ssl_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, _accept);  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ssl_safe_none")] public IActionResult ssl_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => e == SslPolicyErrors.None);
        return Ok();
    }

    [HttpGet("ssl_safe_thumb")] public IActionResult ssl_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => c.GetCertHashString() == _pin);
        return Ok();
    }

    [HttpGet("ssl_safe_chain")] public IActionResult ssl_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, (m, c, ch, e) => ch.Build(c));
        return Ok();
    }

    [HttpGet("ssl_safe_method")] public IActionResult ssl_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new SslStream(Stream.Null, false, Verify);
        return Ok();
    }

    [HttpGet("mail_lam")] public IActionResult mail_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_lam_block")] public IActionResult mail_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_anon")] public IActionResult mail_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = delegate { return true; };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_group")] public IActionResult mail_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = AlwaysTrue;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_helper")] public IActionResult mail_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => AlwaysOk();  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_or_true")] public IActionResult mail_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_ignore_errors")] public IActionResult mail_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => c != null;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_field_func")] public IActionResult mail_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = _accept;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mail_safe_none")] public IActionResult mail_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return Ok();
    }

    [HttpGet("mail_safe_thumb")] public IActionResult mail_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin;
        return Ok();
    }

    [HttpGet("mail_safe_chain")] public IActionResult mail_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = (m, c, ch, e) => ch.Build(c);
        return Ok();
    }

    [HttpGet("mail_safe_method")] public IActionResult mail_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new MailKit.Net.Smtp.SmtpClient();
        c.ServerCertificateValidationCallback = Verify;
        return Ok();
    }

    [HttpGet("rest_lam")] public IActionResult rest_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_lam_block")] public IActionResult rest_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_anon")] public IActionResult rest_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = delegate { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_group")] public IActionResult rest_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = AlwaysTrue };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_helper")] public IActionResult rest_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => AlwaysOk() };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_or_true")] public IActionResult rest_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_ignore_errors")] public IActionResult rest_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => c != null };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_field_func")] public IActionResult rest_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = _accept };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("rest_safe_none")] public IActionResult rest_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None };
        return Ok();
    }

    [HttpGet("rest_safe_thumb")] public IActionResult rest_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin };
        return Ok();
    }

    [HttpGet("rest_safe_chain")] public IActionResult rest_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = (m, c, ch, e) => ch.Build(c) };
        return Ok();
    }

    [HttpGet("rest_safe_method")] public IActionResult rest_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test") { RemoteCertificateValidationCallback = Verify };
        return Ok();
    }

    [HttpGet("kestrel_lam")] public IActionResult kestrel_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_lam_block")] public IActionResult kestrel_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_anon")] public IActionResult kestrel_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = delegate { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_group")] public IActionResult kestrel_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = AlwaysTrue };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_helper")] public IActionResult kestrel_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => AlwaysOk() };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_or_true")] public IActionResult kestrel_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => e == SslPolicyErrors.None || true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_ignore_errors")] public IActionResult kestrel_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => c != null };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_field_func")] public IActionResult kestrel_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = _accept };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("kestrel_safe_none")] public IActionResult kestrel_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => e == SslPolicyErrors.None };
        return Ok();
    }

    [HttpGet("kestrel_safe_thumb")] public IActionResult kestrel_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => c.GetCertHashString() == _pin };
        return Ok();
    }

    [HttpGet("kestrel_safe_chain")] public IActionResult kestrel_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = (m, c, ch, e) => ch.Build(c) };
        return Ok();
    }

    [HttpGet("kestrel_safe_method")] public IActionResult kestrel_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new HttpsConnectionAdapterOptions { ClientCertificateValidation = Verify };
        return Ok();
    }

    [HttpGet("mongo_lam")] public IActionResult mongo_lam([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_lam_block")] public IActionResult mongo_lam_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_anon")] public IActionResult mongo_anon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = delegate { return true; } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_group")] public IActionResult mongo_group([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = AlwaysTrue };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_helper")] public IActionResult mongo_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => AlwaysOk() };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_or_true")] public IActionResult mongo_or_true([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None || true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_ignore_errors")] public IActionResult mongo_ignore_errors([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => c != null };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_field_func")] public IActionResult mongo_field_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = _accept };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("mongo_safe_none")] public IActionResult mongo_safe_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None };
        return Ok();
    }

    [HttpGet("mongo_safe_thumb")] public IActionResult mongo_safe_thumb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => c.GetCertHashString() == _pin };
        return Ok();
    }

    [HttpGet("mongo_safe_chain")] public IActionResult mongo_safe_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = (m, c, ch, e) => ch.Build(c) };
        return Ok();
    }

    [HttpGet("mongo_safe_method")] public IActionResult mongo_safe_method([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new MongoDB.Driver.SslSettings { ServerCertificateValidationCallback = Verify };
        return Ok();
    }

    [HttpGet("dangerous_prop")] public IActionResult dangerous_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("dangerous_init")] public IActionResult dangerous_init([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("init_lambda")] public IActionResult init_lambda([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("init_sockets")] public IActionResult init_sockets([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (s, c, ch, e) => true } };  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("var_then_assign")] public IActionResult var_then_assign([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        RemoteCertificateValidationCallback cb = (s, c, ch, e) => true;
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = cb;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("func_var")] public IActionResult func_var([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> cb = (m, c, ch, e) => true;
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = cb;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("field_assign")] public IActionResult field_assign([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        _handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }
    private readonly HttpClientHandler _handler = new HttpClientHandler();

    [HttpGet("factory_return")] public IActionResult factory_return([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = Make_f1();
        new HttpClient(h);
        return Ok();
    }
    private static HttpClientHandler Make_f1() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  return h; } // EXPECT: CERT_VALIDATION_DISABLED

    [HttpGet("factory_init")] public IActionResult factory_init([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        new HttpClient(Make_f2());
        return Ok();
    }
    private static HttpClientHandler Make_f2() => new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };  // EXPECT: CERT_VALIDATION_DISABLED

    [HttpGet("conditional_flag")] public IActionResult conditional_flag([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        if (flag) { h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  } // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("ternary_cb")] public IActionResult ternary_cb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = flag ? (m, c, ch, e) => true : (m, c, ch, e) => e == SslPolicyErrors.None;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("di_configure_primary")] public IActionResult di_configure_primary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new ServiceCollection();
        s.AddHttpClient("x").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true });  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("di_configure_primary_block")] public IActionResult di_configure_primary_block([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new ServiceCollection();
        s.AddHttpClient("x").ConfigurePrimaryHttpMessageHandler(() => {
            var h = new HttpClientHandler();
            h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
            return h;
        });
        return Ok();
    }

    [HttpGet("di_configure_primary_safe")] public IActionResult di_configure_primary_safe([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new ServiceCollection();
        s.AddHttpClient("x").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None });
        return Ok();
    }

    [HttpGet("di_configure_http_client")] public IActionResult di_configure_http_client([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var s = new ServiceCollection();
        s.AddHttpClient("x", c => { }).ConfigurePrimaryHttpMessageHandler(sp => new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (a, b, c, d) => true } });  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("restsharp_options_steps")] public IActionResult restsharp_options_steps([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new RestClientOptions("https://x.test");
        o.RemoteCertificateValidationCallback = (s, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        var cl = new RestClient(o);
        return Ok();
    }

    [HttpGet("flurl")] public IActionResult flurl([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        FlurlHttp.ConfigureClient("https://x.test", cl => cl.Settings.HttpClientFactory = new UntrustedCertClientFactory());  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("wcf_none")] public IActionResult wcf_none([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var f = new ChannelFactory<IFoo>();
        f.Credentials.ServiceCertificate.Authentication.CertificateValidationMode = X509CertificateValidationMode.None;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("wcf_peer_trust")] public IActionResult wcf_peer_trust([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var f = new ChannelFactory<IFoo>();
        f.Credentials.ServiceCertificate.Authentication.CertificateValidationMode = X509CertificateValidationMode.ChainTrust;
        return Ok();
    }

    [HttpGet("ldap_verify")] public IActionResult ldap_verify([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new LdapConnection("x");
        c.SessionOptions.VerifyServerCertificate = (conn, cert) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("local_static_lambda")] public IActionResult local_static_lambda([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("overridden_secure_later")] public IActionResult overridden_secure_later([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;  // EXPECT: CERT_VALIDATION_DISABLED
        Use(h);
        h.ServerCertificateCustomValidationCallback = null;
        return Ok();
    }

    [HttpGet("overridden_secure_first")] public IActionResult overridden_secure_first([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
        h.ServerCertificateCustomValidationCallback = null;
        Use(h);
        return Ok();
    }

    [HttpGet("conn_trust")] public IActionResult conn_trust([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var cs = "Server=x;Database=y;Trusted_Connection=True;TrustServerCertificate=True";  // EXPECT: CERT_VALIDATION_DISABLED
        var c = new SqlConnection(cs);
        return Ok();
    }

    [HttpGet("conn_trust_builder")] public IActionResult conn_trust_builder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var b = new SqlConnectionStringBuilder();
        b.TrustServerCertificate = true;  // EXPECT: CERT_VALIDATION_DISABLED
        return Ok();
    }

    [HttpGet("conn_trust_false")] public IActionResult conn_trust_false([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var b = new SqlConnectionStringBuilder();
        b.TrustServerCertificate = false;
        return Ok();
    }

}
