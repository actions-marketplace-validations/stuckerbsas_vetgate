// FIXTURE-RULES: REGEX_INJECTION, XSS_RAW_HTML, CMD_INJ, OPEN_REDIRECT
using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Html; using Microsoft.AspNetCore.Mvc.Rendering; using Microsoft.AspNetCore.Components;
using System; using System.Collections.Generic; using System.Linq; using System.Text; using System.Text.RegularExpressions; using System.Web; using System.Net; using System.Text.Encodings.Web; using System.Text.Json;
using System; using System.Collections.Generic; using System.Text; using System.Text.RegularExpressions; using System.Web; using System.Net; using System.Text.Encodings.Web; using System.Text.Json;
namespace VetGate.Fixtures.PrecisionRegexXss;

public class RegexForms : Controller {
  private string _f; private readonly List<string> _l = new();
  static readonly Dictionary<string,string> Pats = new() { ["a"] = "^a+$", ["b"] = "^b$" };
  [HttpGet("r1")] public bool R1(string q) { return new Regex("^" + Regex.Escape(q) + "$").IsMatch("x"); }
  [HttpGet("r2")] public bool R2(string q) { _f = Regex.Escape(q); return new Regex(_f).IsMatch("x"); }
  [HttpGet("r3")] public bool R3(string q) { var d = new Dto { Pat = Regex.Escape(q) }; return Regex.IsMatch("x", d.Pat); }
  [HttpGet("r4")] public bool R4(string q) { _l.Add(Regex.Escape(q)); return Regex.IsMatch("x", _l[0]); }
  [HttpGet("r5")] public bool R5(string q) { var sb = new StringBuilder("^"); sb.Append(Regex.Escape(q)); sb.Append("$"); return Regex.IsMatch("x", sb.ToString()); }
  [HttpGet("r6")] public bool R6(string q) { var e = Regex.Escape(q); return Regex.IsMatch("x", $"^{e}$"); }
  [HttpGet("r7")] public bool R7(string q) { return new Regex(q, RegexOptions.None, TimeSpan.FromSeconds(1)).IsMatch("x"); } // EXPECT: REGEX_INJECTION (low: timeout)
  [HttpGet("r8")] public bool R8(string q) { return Regex.IsMatch("x", q, RegexOptions.NonBacktracking); } // EXPECT: REGEX_INJECTION (low: NonBacktracking)
  [HttpGet("r9")] public bool R9(string q) { return Regex.IsMatch(q, "^[a-z]+$"); }
  [HttpGet("r10")] public bool R10(string q) { return new Regex("^[a-z]+$").IsMatch(q); }
  [HttpGet("r11")] public bool R11(string q) { return Pats.TryGetValue(q, out var p) && Regex.IsMatch("x", p); }
  [HttpGet("r12")] public bool R12(string q) { var p = q switch { "a" => "^a$", _ => "^z$" }; return Regex.IsMatch("x", p); }
  [HttpGet("r13")] public bool R13(string q) { return "x".Contains(q) || "x".StartsWith(q) || "x".IndexOf(q) >= 0; }
  private static string Esc(string s) => Regex.Escape(s);
  [HttpGet("r14")] public bool R14(string q) { return Regex.IsMatch("x", Esc(q)); }
  [HttpGet("r15")] public bool R15(string q) { return Regex.IsMatch("x", "^" + q); } // EXPECT: REGEX_INJECTION
  [HttpGet("r16")] public bool R16(string q) { return Regex.IsMatch("x", Pats[q]); }
  [HttpGet("r17")] public bool R17(string q) { return Regex.IsMatch(q, Pats["a"]); }
  [HttpGet("r18")] public bool R18(string q) { var m = Regex.Match("abc", "(a+)+$"); return Regex.IsMatch("x", Regex.Replace(q, "[^a-z]", "")); }
}
public class XssForms : Controller {
  private string _f; private readonly List<string> _l = new();
  [HttpGet("x1")] public IActionResult X1(string q) => Content("<p>" + HtmlEncoder.Default.Encode(q) + "</p>", "text/html");
  [HttpGet("x2")] public IActionResult X2(string q) => Content("<p>" + WebUtility.HtmlEncode(q) + "</p>", "text/html");
  [HttpGet("x3")] public IActionResult X3(string q) => Content("<p>" + HttpUtility.HtmlEncode(q) + "</p>", "text/html");
  [HttpGet("x4")] public IActionResult X4(string q) => Content($"<p>{HttpUtility.HtmlAttributeEncode(q)}</p>", "text/html");
  [HttpGet("x5")] public IActionResult X5(string q) { var sb = new StringBuilder("<p>"); sb.Append(WebUtility.HtmlEncode(q)); sb.Append("</p>"); return Content(sb.ToString(), "text/html"); }
  [HttpGet("x6")] public IActionResult X6(string q) { _f = WebUtility.HtmlEncode(q); return Content("<b>" + _f + "</b>", "text/html"); }
  [HttpGet("x7")] public IActionResult X7(string q) { _l.Add(WebUtility.HtmlEncode(q)); return Content(string.Join("", _l), "text/html"); }
  [HttpGet("x8")] public IActionResult X8(string q) { var tb = new TagBuilder("p"); tb.InnerHtml.Append(q); return Content(tb.ToString(), "text/html"); }
  [HttpGet("x9")] public IActionResult X9(string q) { var tb = new TagBuilder("p"); tb.SetInnerText(q); return Content(tb.ToString(), "text/html"); }
  [HttpGet("x11")] public IActionResult X11(int q) { return Content("<p>" + q + "</p>", "text/html"); }
  [HttpGet("x12")] public IActionResult X12(string q) { var g = Guid.Parse(q); return Content("<p>" + g + "</p>", "text/html"); }
  [HttpGet("x13")] public IActionResult X13(string q) { var n = int.Parse(q); return Content("<p>" + n + "</p>", "text/html"); }
  [HttpGet("x14")] public IActionResult X14(string q) { var d = DateTime.Parse(q); return Content("<p>" + d + "</p>", "text/html"); }
  [HttpGet("x15")] public IActionResult X15(string q) { return Content(JsonSerializer.Serialize(new { q }), "application/json"); }
  private static string Enc(string s) => WebUtility.HtmlEncode(s);
  [HttpGet("x17")] public IActionResult X17(string q) { return Content("<p>" + Enc(q) + "</p>", "text/html"); }
  [HttpGet("x18")] public IActionResult X18(string q) { return new ContentResult { Content = "<p>" + AntiXssEncoder.HtmlEncode(q, true) + "</p>", ContentType = "text/html" }; }
  [HttpGet("x19")] public object X19(string q) { return new HtmlString("<p>" + JavaScriptEncoder.Default.Encode(q) + "</p>"); }
  [HttpGet("x20")] public object X20(string q) { return new HtmlString("<p>" + UrlEncoder.Default.Encode(q) + "</p>"); }
  [HttpGet("x21")] public object X21(string q) { return new HtmlString("<p>" + q + "</p>"); } // EXPECT: XSS_RAW_HTML
  [HttpGet("x22")] public object X22(string q) { return new HtmlString("<p>" + Regex.Escape(q) + "</p>"); } // EXPECT: XSS_RAW_HTML (wrong encoder)
  [HttpGet("x23")] public IActionResult X23(string q) { Response.Headers["Content-Type"]="text/html"; Response.WriteAsync("<p>" + WebUtility.HtmlEncode(q)); return Ok(); }
  [HttpGet("x24")] public IActionResult X24(string q) { var e = WebUtility.HtmlEncode(q); var s = $"<p>{e}</p>"; return Content(s, "text/html"); }
  [HttpGet("x25")] public object X25(string q) { return new MarkupString("<p>" + WebUtility.HtmlEncode(q) + "</p>"); }
}

public enum Color { Red, Blue }
public class Dto { public string Pat { get; set; } public string Name { get; set; } public int Age { get; set; } public Color C { get; set; } }
public class MoreForms : Controller {
  static readonly Dictionary<string,string> Pats = new() { ["a"] = "^a+$" };
  private static string Quote(string s) { var t = Regex.Escape(s); return t; }
  private static string Clean(string s) => Regex.Replace(s, "[^a-zA-Z0-9]", "");
  [HttpGet("1")] public bool R1(string q) { var sb = new StringBuilder(); sb.AppendFormat("^{0}$", Regex.Escape(q)); return Regex.IsMatch("x", sb.ToString()); }
  [HttpGet("2")] public bool R2(string q) { return Regex.IsMatch("x", Quote(q)); }
  [HttpGet("3")] public bool R3(string q) { return Regex.IsMatch("x", Pats.GetValueOrDefault(q) ?? "^$"); }
  [HttpGet("4")] public bool R4(string q) { string p; switch (q) { case "a": p = "^a$"; break; default: p = "^z$"; break; } return Regex.IsMatch("x", p); }
  [HttpGet("5")] public bool R5(string q) { return Regex.IsMatch("x", "^" + Clean(q)); }
  [HttpGet("6")] public bool R6(Dto d) { return Regex.IsMatch("x", "^" + Regex.Escape(d.Name)); }
  [HttpGet("7")] public bool R7(string q) { var rx = new Regex(Regex.Escape(q), RegexOptions.IgnoreCase); return rx.IsMatch("x"); }
  [HttpGet("8")] public bool R8(string q) { return Regex.IsMatch(q, Pats["a"]) && q.Contains("x") && q.StartsWith("y"); }
  [HttpGet("9")] public bool R9(string q) { var m = Regex.Matches("some text", Regex.Escape(q)); return m.Count > 0; }
  [HttpGet("10")] public bool R10(string q) { var parts = q.Split(',').Select(Regex.Escape); return Regex.IsMatch("x", string.Join("|", parts)); }
  [HttpGet("11")] public bool R11(string q) { var parts = q.Split(',').Select(p => Regex.Escape(p.Trim())).ToList(); return Regex.IsMatch("x", "(" + string.Join("|", parts) + ")"); }
  [HttpGet("a")] public IActionResult A1(Color c) => Content("<p>" + c + "</p>", "text/html");
  [HttpGet("b")] public IActionResult A2(string q) { var c = Enum.Parse<Color>(q); return Content("<p>" + c + "</p>", "text/html"); }
  [HttpGet("c")] public IActionResult A3(string q) { Enum.TryParse<Color>(q, out var c); return Content("<p>" + c + "</p>", "text/html"); }
  [HttpGet("d")] public IActionResult A4(string q) { var n = Convert.ToInt32(q); return Content("<p>" + n + "</p>", "text/html"); }
  [HttpGet("e")] public IActionResult A5(string q) { var n = decimal.Parse(q); return Content($"<p>{n}</p>", "text/html"); }
  [HttpGet("f")] public IActionResult A6(string q) { return Content($"<p>{WebUtility.HtmlEncode(q)}</p>", "text/html"); }
  [HttpGet("g")] public IActionResult A7(string q) { return Content("<script>var x='" + JavaScriptEncoder.Default.Encode(q) + "';</script>", "text/html"); }
  [HttpGet("h")] public IActionResult A8(string q) { return Content("<a href='/s?q=" + UrlEncoder.Default.Encode(q) + "'>x</a>", "text/html"); }
  [HttpGet("i")] public IActionResult A9(string q) { return Content("<p>" + HttpUtility.HtmlEncode(q) + "</p>", "text/html"); }
  [HttpGet("j")] public IActionResult B1(string q) { return Content("<p>" + Microsoft.Security.Application.Encoder.HtmlEncode(q) + "</p>", "text/html"); }
  [HttpGet("k")] public IActionResult B2(string q) { return Content("<p>" + System.Web.Security.AntiXss.AntiXssEncoder.HtmlEncode(q, false) + "</p>", "text/html"); }
  [HttpGet("l")] public IActionResult B3(Dto d) { return Content("<p>" + d.Age + "</p>", "text/html"); }
  [HttpGet("m")] public IActionResult B4(Dto d) { return Content("<p>" + d.C + "</p>", "text/html"); }
  [HttpGet("n")] public IActionResult B5(Dto d) { return Content("<p>" + HtmlEncoder.Default.Encode(d.Name) + "</p>", "text/html"); }
  [HttpGet("o")] public IActionResult B6(Dto d) { var tb = new TagBuilder("div"); tb.InnerHtml.AppendHtml("<b>"); tb.InnerHtml.Append(d.Name); tb.InnerHtml.AppendHtml("</b>"); return Content(tb.ToString(), "text/html"); }
  [HttpGet("p")] public IActionResult B7(string q) { return Json(new { q }); }
  [HttpGet("q")] public IActionResult B8(string q) { return Content(JsonSerializer.Serialize(new { q }), "application/json"); }
  [HttpGet("r")] public IActionResult B9(string q) { Response.ContentType = "application/json"; Response.WriteAsync(JsonSerializer.Serialize(new { q })); return new EmptyResult(); }
  [HttpGet("s")] public object B10(string q) { return new HtmlString("<p>" + HtmlEncoder.Default.Encode(q) + "</p>"); }
  [HttpGet("t")] public object B11(string q) { return (MarkupString)("<p>" + WebUtility.HtmlEncode(q) + "</p>"); }
  [HttpGet("u")] public IActionResult B12(string q) { var enc = HtmlEncoder.Default; return Content("<p>" + enc.Encode(q) + "</p>", "text/html"); }
  [HttpGet("v")] public IActionResult B13(string q) { var s = q.Length > 10 ? q.Substring(0, 10) : q; return Content("<p>" + WebUtility.HtmlEncode(s) + "</p>", "text/html"); }
  [HttpGet("w")] public IActionResult B14(string q) { var items = q.Split(',').Select(WebUtility.HtmlEncode); return Content("<ul>" + string.Join("", items.Select(i => "<li>" + i + "</li>")) + "</ul>", "text/html"); }
}

// An encoder protects only the sink class it is made for: HTML / regex escaping says nothing about a command or SQL text.
public class WrongEncoderForSink : Controller
{
    [HttpGet("w1")] public void W1([FromQuery] string q) { System.Diagnostics.Process.Start("tool", WebUtility.HtmlEncode(q)); } // EXPECT: CMD_INJ
    [HttpGet("w2")] public void W2([FromQuery] string q) { System.Diagnostics.Process.Start("tool", Regex.Escape(q)); } // EXPECT: CMD_INJ
    [HttpGet("w3")] public IActionResult W3([FromQuery] string q) { return Redirect(HtmlEncoder.Default.Encode(q)); } // EXPECT: OPEN_REDIRECT
    [HttpGet("w4")] public bool W4([FromQuery] string q) { return Regex.IsMatch("x", WebUtility.HtmlEncode(q)); } // EXPECT: REGEX_INJECTION
}
