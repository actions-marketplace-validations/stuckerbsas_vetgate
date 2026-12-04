// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
using System;
using System.Web;
using System.Web.UI.WebControls;

public class ErrorHandler : IHttpHandler
{
    protected Label errorLabel;
    private string notAControl;

    public bool IsReusable => false;

    public void ProcessRequest(HttpContext ctx)
    {
        try
        {
            Work();
        }
        catch (Exception ex)
        {
            ctx.Response.Write(ex.ToString()); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
            errorLabel.Text = ex.StackTrace; // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
            Console.WriteLine(ex.ToString());
            ctx.Response.Write("Something went wrong");
            errorLabel.Text = "Something went wrong";
            notAControl = ex.ToString();
        }
    }

    private static void Work() { }
}
