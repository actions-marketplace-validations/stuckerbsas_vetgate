using System.Xml;

var app = WebApplication.CreateBuilder(args).Build();
var doc = new XmlDocument();
doc.Load("data/stock.xml");

app.MapGet("/stock", (string sku) =>
{
    var xpath = $"/stock/item[@sku='{sku}']/qty";
    var n = doc.SelectSingleNode(xpath);
    return Results.Ok(n?.InnerText);
});

app.Run();
