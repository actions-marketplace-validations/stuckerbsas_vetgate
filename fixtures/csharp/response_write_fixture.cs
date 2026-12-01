// FIXTURE-RULES: XSS_RAW_HTML
using System;
using System.Web;

public class LegacyPage : System.Web.UI.Page
{
    protected void VulnQueryString()
    {
        Response.Write("Hello " + Request.QueryString["name"]); // EXPECT: XSS_RAW_HTML
    }

    protected void VulnParams()
    {
        string q = Request.Params.Get("q");
        HttpContext.Current.Response.Write("<p>" + q + "</p>"); // EXPECT: XSS_RAW_HTML
    }

    protected void VulnOutput()
    {
        Response.Output.Write(Request["bio"]); // EXPECT: XSS_RAW_HTML
    }

    protected void SafeEncoded()
    {
        Response.Write(HttpUtility.HtmlEncode(Request.Params["q"]));
    }

    protected void SafeLiteral()
    {
        Response.Write("<p>static</p>");
    }

    protected void SafeJson()
    {
        Response.ContentType = "application/json";
        Response.Write(Request.Params["callback"]);
    }

    protected void SafeServerVariable()
    {
        Response.Write(Request.ServerVariables["REMOTE_ADDR"]);
    }
}
