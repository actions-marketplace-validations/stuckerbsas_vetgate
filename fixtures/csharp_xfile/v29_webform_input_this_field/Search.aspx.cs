using System;
using System.Web.UI;
using System.Web.UI.WebControls;

public partial class SearchPage : Page
{
    protected TextBox txtTerm;
    private readonly ReportQueries _queries = new ReportQueries();

    protected void Search_Click(object sender, EventArgs e)
    {
        _queries.Find(this.txtTerm.Text);
    }
}
