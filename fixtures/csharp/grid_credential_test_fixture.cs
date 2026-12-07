// FIXTURE-RULES: HARDCODED_SECRET
using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text;
using System.Security.Cryptography.X509Certificates;
using System.Data.SqlClient;
using Amazon.Runtime;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using MongoDB.Driver;

namespace VetGate.Fixtures.GridCred;

public class CredGrid : Controller
{
    private readonly IConfiguration _cfg = null;
    private readonly HttpClient _http = null;
    private readonly SecretClient _vault = null;

    [HttpGet("netcred_v1_inline")] public IActionResult netcred_v1_inline([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", "Sup3rS3cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v2_const")] public IActionResult netcred_v2_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", K_netcred);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private const string K_netcred = "Sup3rS3cret!x9";

    [HttpGet("netcred_v3_static_ro")] public IActionResult netcred_v3_static_ro([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", S_netcred);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static readonly string S_netcred = "Sup3rS3cret!x9";

    [HttpGet("netcred_v4_field")] public IActionResult netcred_v4_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", _f_netcred);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private readonly string _f_netcred = "Sup3rS3cret!x9";

    [HttpGet("netcred_v5_prop_default")] public IActionResult netcred_v5_prop_default([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", P_netcred);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private string P_netcred { get; set; } = "Sup3rS3cret!x9";

    [HttpGet("netcred_v6_default_param")] public IActionResult netcred_v6_default_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Run_netcred();
        return Ok();
    }
    private void Run_netcred(string v = "Sup3rS3cret!x9") { var c = new NetworkCredential("svc_app", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("netcred_v7_initializer")] public IActionResult netcred_v7_initializer([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new Opts { Secret = "Sup3rS3cret!x9" };
        var c = new NetworkCredential("svc_app", o.Secret);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v8_local")] public IActionResult netcred_v8_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = "Sup3rS3cret!x9";
        var c = new NetworkCredential("svc_app", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v9_helper")] public IActionResult netcred_v9_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", Get_netcred());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Get_netcred() => "Sup3rS3cret!x9";

    [HttpGet("netcred_v10_concat")] public IActionResult netcred_v10_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", "Sup3rS3" + "cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v11_ternary")] public IActionResult netcred_v11_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", flag ? "Sup3rS3cret!x9" : "fallback-netcred-secret");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v12_switch")] public IActionResult netcred_v12_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = k switch { 1 => "Sup3rS3cret!x9", _ => "other-netcred-pass" };
        var c = new NetworkCredential("svc_app", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v13_tuple")] public IActionResult netcred_v13_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var (u, v) = ("svc", "Sup3rS3cret!x9");
        var c = new NetworkCredential("svc_app", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_v14_helper2")] public IActionResult netcred_v14_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", Outer_netcred());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Inner_netcred() => "Sup3rS3cret!x9";
    private static string Outer_netcred() { var s = Inner_netcred(); return s; }

    [HttpGet("netcred_v15_method_arg")] public IActionResult netcred_v15_method_arg([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Use_netcred("Sup3rS3cret!x9");
        return Ok();
    }
    private void Use_netcred(string v) { var c = new NetworkCredential("svc_app", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("netcred_v16_static_class")] public IActionResult netcred_v16_static_class([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", Creds.Netcred);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("netcred_safe_config")] public IActionResult netcred_safe_config([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", _cfg["Secrets:X"]);
        return Ok();
    }

    [HttpGet("netcred_safe_env")] public IActionResult netcred_safe_env([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", Environment.GetEnvironmentVariable("X_SECRET"));
        return Ok();
    }

    [HttpGet("netcred_safe_param")] public IActionResult netcred_safe_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", q);
        return Ok();
    }

    [HttpGet("netcred_safe_empty")] public IActionResult netcred_safe_empty([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", "");
        return Ok();
    }

    [HttpGet("netcred_safe_placeholder")] public IActionResult netcred_safe_placeholder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", "<password>");
        return Ok();
    }

    [HttpGet("netcred_safe_vault")] public IActionResult netcred_safe_vault([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new NetworkCredential("svc_app", _vault.GetSecret("x").Value);
        return Ok();
    }

    [HttpGet("aws_v1_inline")] public IActionResult aws_v1_inline([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v2_const")] public IActionResult aws_v2_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", K_aws);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private const string K_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";

    [HttpGet("aws_v3_static_ro")] public IActionResult aws_v3_static_ro([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", S_aws);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static readonly string S_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";

    [HttpGet("aws_v4_field")] public IActionResult aws_v4_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", _f_aws);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private readonly string _f_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";

    [HttpGet("aws_v5_prop_default")] public IActionResult aws_v5_prop_default([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", P_aws);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private string P_aws { get; set; } = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";

    [HttpGet("aws_v6_default_param")] public IActionResult aws_v6_default_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Run_aws();
        return Ok();
    }
    private void Run_aws(string v = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY") { var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("aws_v7_initializer")] public IActionResult aws_v7_initializer([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new Opts { Secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY" };
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", o.Secret);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v8_local")] public IActionResult aws_v8_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v9_helper")] public IActionResult aws_v9_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", Get_aws());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Get_aws() => "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";

    [HttpGet("aws_v10_concat")] public IActionResult aws_v10_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDEN" + "G/bPxRfiCYzEXAMPLEKEY");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v11_ternary")] public IActionResult aws_v11_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", flag ? "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY" : "fallback-aws-secret");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v12_switch")] public IActionResult aws_v12_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = k switch { 1 => "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY", _ => "other-aws-pass" };
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v13_tuple")] public IActionResult aws_v13_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var (u, v) = ("svc", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY");
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_v14_helper2")] public IActionResult aws_v14_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", Outer_aws());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Inner_aws() => "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";
    private static string Outer_aws() { var s = Inner_aws(); return s; }

    [HttpGet("aws_v15_method_arg")] public IActionResult aws_v15_method_arg([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Use_aws("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY");
        return Ok();
    }
    private void Use_aws(string v) { var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("aws_v16_static_class")] public IActionResult aws_v16_static_class([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", Creds.Aws);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("aws_safe_config")] public IActionResult aws_safe_config([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", _cfg["Secrets:X"]);
        return Ok();
    }

    [HttpGet("aws_safe_env")] public IActionResult aws_safe_env([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", Environment.GetEnvironmentVariable("X_SECRET"));
        return Ok();
    }

    [HttpGet("aws_safe_param")] public IActionResult aws_safe_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", q);
        return Ok();
    }

    [HttpGet("aws_safe_empty")] public IActionResult aws_safe_empty([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", "");
        return Ok();
    }

    [HttpGet("aws_safe_placeholder")] public IActionResult aws_safe_placeholder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", "<password>");
        return Ok();
    }

    [HttpGet("aws_safe_vault")] public IActionResult aws_safe_vault([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", _vault.GetSecret("x").Value);
        return Ok();
    }

    [HttpGet("azure_v1_inline")] public IActionResult azure_v1_inline([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", "Q8~abcdefghijklmnopqrstuvwxyz0123456789");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v2_const")] public IActionResult azure_v2_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", K_azure);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private const string K_azure = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";

    [HttpGet("azure_v3_static_ro")] public IActionResult azure_v3_static_ro([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", S_azure);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static readonly string S_azure = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";

    [HttpGet("azure_v4_field")] public IActionResult azure_v4_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", _f_azure);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private readonly string _f_azure = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";

    [HttpGet("azure_v5_prop_default")] public IActionResult azure_v5_prop_default([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", P_azure);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private string P_azure { get; set; } = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";

    [HttpGet("azure_v6_default_param")] public IActionResult azure_v6_default_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Run_azure();
        return Ok();
    }
    private void Run_azure(string v = "Q8~abcdefghijklmnopqrstuvwxyz0123456789") { var c = new ClientSecretCredential("tenant-id", "client-id", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("azure_v7_initializer")] public IActionResult azure_v7_initializer([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new Opts { Secret = "Q8~abcdefghijklmnopqrstuvwxyz0123456789" };
        var c = new ClientSecretCredential("tenant-id", "client-id", o.Secret);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v8_local")] public IActionResult azure_v8_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";
        var c = new ClientSecretCredential("tenant-id", "client-id", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v9_helper")] public IActionResult azure_v9_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", Get_azure());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Get_azure() => "Q8~abcdefghijklmnopqrstuvwxyz0123456789";

    [HttpGet("azure_v10_concat")] public IActionResult azure_v10_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", "Q8~abcdefghijklmnop" + "qrstuvwxyz0123456789");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v11_ternary")] public IActionResult azure_v11_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", flag ? "Q8~abcdefghijklmnopqrstuvwxyz0123456789" : "fallback-azure-secret");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v12_switch")] public IActionResult azure_v12_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = k switch { 1 => "Q8~abcdefghijklmnopqrstuvwxyz0123456789", _ => "other-azure-pass" };
        var c = new ClientSecretCredential("tenant-id", "client-id", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v13_tuple")] public IActionResult azure_v13_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var (u, v) = ("svc", "Q8~abcdefghijklmnopqrstuvwxyz0123456789");
        var c = new ClientSecretCredential("tenant-id", "client-id", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_v14_helper2")] public IActionResult azure_v14_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", Outer_azure());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Inner_azure() => "Q8~abcdefghijklmnopqrstuvwxyz0123456789";
    private static string Outer_azure() { var s = Inner_azure(); return s; }

    [HttpGet("azure_v15_method_arg")] public IActionResult azure_v15_method_arg([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Use_azure("Q8~abcdefghijklmnopqrstuvwxyz0123456789");
        return Ok();
    }
    private void Use_azure(string v) { var c = new ClientSecretCredential("tenant-id", "client-id", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("azure_v16_static_class")] public IActionResult azure_v16_static_class([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", Creds.Azure);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("azure_safe_config")] public IActionResult azure_safe_config([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", _cfg["Secrets:X"]);
        return Ok();
    }

    [HttpGet("azure_safe_env")] public IActionResult azure_safe_env([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", Environment.GetEnvironmentVariable("X_SECRET"));
        return Ok();
    }

    [HttpGet("azure_safe_param")] public IActionResult azure_safe_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", q);
        return Ok();
    }

    [HttpGet("azure_safe_empty")] public IActionResult azure_safe_empty([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", "");
        return Ok();
    }

    [HttpGet("azure_safe_placeholder")] public IActionResult azure_safe_placeholder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", "<password>");
        return Ok();
    }

    [HttpGet("azure_safe_vault")] public IActionResult azure_safe_vault([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new ClientSecretCredential("tenant-id", "client-id", _vault.GetSecret("x").Value);
        return Ok();
    }

    [HttpGet("pfx_v1_inline")] public IActionResult pfx_v1_inline([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", "Sup3rS3cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v2_const")] public IActionResult pfx_v2_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", K_pfx);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private const string K_pfx = "Sup3rS3cret!x9";

    [HttpGet("pfx_v3_static_ro")] public IActionResult pfx_v3_static_ro([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", S_pfx);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static readonly string S_pfx = "Sup3rS3cret!x9";

    [HttpGet("pfx_v4_field")] public IActionResult pfx_v4_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", _f_pfx);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private readonly string _f_pfx = "Sup3rS3cret!x9";

    [HttpGet("pfx_v5_prop_default")] public IActionResult pfx_v5_prop_default([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", P_pfx);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private string P_pfx { get; set; } = "Sup3rS3cret!x9";

    [HttpGet("pfx_v6_default_param")] public IActionResult pfx_v6_default_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Run_pfx();
        return Ok();
    }
    private void Run_pfx(string v = "Sup3rS3cret!x9") { var c = new X509Certificate2("cert.pfx", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("pfx_v7_initializer")] public IActionResult pfx_v7_initializer([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new Opts { Secret = "Sup3rS3cret!x9" };
        var c = new X509Certificate2("cert.pfx", o.Secret);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v8_local")] public IActionResult pfx_v8_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = "Sup3rS3cret!x9";
        var c = new X509Certificate2("cert.pfx", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v9_helper")] public IActionResult pfx_v9_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", Get_pfx());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Get_pfx() => "Sup3rS3cret!x9";

    [HttpGet("pfx_v10_concat")] public IActionResult pfx_v10_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", "Sup3rS3" + "cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v11_ternary")] public IActionResult pfx_v11_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", flag ? "Sup3rS3cret!x9" : "fallback-pfx-secret");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v12_switch")] public IActionResult pfx_v12_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = k switch { 1 => "Sup3rS3cret!x9", _ => "other-pfx-pass" };
        var c = new X509Certificate2("cert.pfx", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v13_tuple")] public IActionResult pfx_v13_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var (u, v) = ("svc", "Sup3rS3cret!x9");
        var c = new X509Certificate2("cert.pfx", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_v14_helper2")] public IActionResult pfx_v14_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", Outer_pfx());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Inner_pfx() => "Sup3rS3cret!x9";
    private static string Outer_pfx() { var s = Inner_pfx(); return s; }

    [HttpGet("pfx_v15_method_arg")] public IActionResult pfx_v15_method_arg([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Use_pfx("Sup3rS3cret!x9");
        return Ok();
    }
    private void Use_pfx(string v) { var c = new X509Certificate2("cert.pfx", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("pfx_v16_static_class")] public IActionResult pfx_v16_static_class([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", Creds.Pfx);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("pfx_safe_config")] public IActionResult pfx_safe_config([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", _cfg["Secrets:X"]);
        return Ok();
    }

    [HttpGet("pfx_safe_env")] public IActionResult pfx_safe_env([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", Environment.GetEnvironmentVariable("X_SECRET"));
        return Ok();
    }

    [HttpGet("pfx_safe_param")] public IActionResult pfx_safe_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", q);
        return Ok();
    }

    [HttpGet("pfx_safe_empty")] public IActionResult pfx_safe_empty([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", "");
        return Ok();
    }

    [HttpGet("pfx_safe_placeholder")] public IActionResult pfx_safe_placeholder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", "<password>");
        return Ok();
    }

    [HttpGet("pfx_safe_vault")] public IActionResult pfx_safe_vault([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new X509Certificate2("cert.pfx", _vault.GetSecret("x").Value);
        return Ok();
    }

    [HttpGet("smtp_v1_inline")] public IActionResult smtp_v1_inline([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", "Sup3rS3cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v2_const")] public IActionResult smtp_v2_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", K_smtp);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private const string K_smtp = "Sup3rS3cret!x9";

    [HttpGet("smtp_v3_static_ro")] public IActionResult smtp_v3_static_ro([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", S_smtp);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static readonly string S_smtp = "Sup3rS3cret!x9";

    [HttpGet("smtp_v4_field")] public IActionResult smtp_v4_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", _f_smtp);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private readonly string _f_smtp = "Sup3rS3cret!x9";

    [HttpGet("smtp_v5_prop_default")] public IActionResult smtp_v5_prop_default([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", P_smtp);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private string P_smtp { get; set; } = "Sup3rS3cret!x9";

    [HttpGet("smtp_v6_default_param")] public IActionResult smtp_v6_default_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Run_smtp();
        return Ok();
    }
    private void Run_smtp(string v = "Sup3rS3cret!x9") { var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("smtp_v7_initializer")] public IActionResult smtp_v7_initializer([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var o = new Opts { Secret = "Sup3rS3cret!x9" };
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", o.Secret);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v8_local")] public IActionResult smtp_v8_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = "Sup3rS3cret!x9";
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v9_helper")] public IActionResult smtp_v9_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", Get_smtp());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Get_smtp() => "Sup3rS3cret!x9";

    [HttpGet("smtp_v10_concat")] public IActionResult smtp_v10_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", "Sup3rS3" + "cret!x9");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v11_ternary")] public IActionResult smtp_v11_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", flag ? "Sup3rS3cret!x9" : "fallback-smtp-secret");  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v12_switch")] public IActionResult smtp_v12_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var v = k switch { 1 => "Sup3rS3cret!x9", _ => "other-smtp-pass" };
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v13_tuple")] public IActionResult smtp_v13_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var (u, v) = ("svc", "Sup3rS3cret!x9");
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", v);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_v14_helper2")] public IActionResult smtp_v14_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", Outer_smtp());  // EXPECT: HARDCODED_SECRET
        return Ok();
    }
    private static string Inner_smtp() => "Sup3rS3cret!x9";
    private static string Outer_smtp() { var s = Inner_smtp(); return s; }

    [HttpGet("smtp_v15_method_arg")] public IActionResult smtp_v15_method_arg([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        Use_smtp("Sup3rS3cret!x9");
        return Ok();
    }
    private void Use_smtp(string v) { var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", v);  } // EXPECT: HARDCODED_SECRET

    [HttpGet("smtp_v16_static_class")] public IActionResult smtp_v16_static_class([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", Creds.Smtp);  // EXPECT: HARDCODED_SECRET
        return Ok();
    }

    [HttpGet("smtp_safe_config")] public IActionResult smtp_safe_config([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", _cfg["Secrets:X"]);
        return Ok();
    }

    [HttpGet("smtp_safe_env")] public IActionResult smtp_safe_env([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", Environment.GetEnvironmentVariable("X_SECRET"));
        return Ok();
    }

    [HttpGet("smtp_safe_param")] public IActionResult smtp_safe_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", q);
        return Ok();
    }

    [HttpGet("smtp_safe_empty")] public IActionResult smtp_safe_empty([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", "");
        return Ok();
    }

    [HttpGet("smtp_safe_placeholder")] public IActionResult smtp_safe_placeholder([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", "<password>");
        return Ok();
    }

    [HttpGet("smtp_safe_vault")] public IActionResult smtp_safe_vault([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k)
    {
        var c = new SmtpClient("mail"); c.Credentials = new NetworkCredential("u", _vault.GetSecret("x").Value);
        return Ok();
    }

}

public static class Creds
{
    public static readonly string Netcred = "Sup3rS3cret!x9";
    public static readonly string Aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";
    public static readonly string Azure = "Q8~abcdefghijklmnopqrstuvwxyz0123456789";
    public static readonly string Pfx = "Sup3rS3cret!x9";
    public static readonly string Smtp = "Sup3rS3cret!x9";
}

public class Opts { public string Secret { get; set; } }
