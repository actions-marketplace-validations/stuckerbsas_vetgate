using System.DirectoryServices;

var app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/people", (string dept) =>
{
    var ds = new DirectorySearcher(new DirectoryEntry("LDAP://corp.local"));
    var filter = string.Format("(department={0})", dept);
    ds.Filter = filter;
    var names = new List<string>();
    foreach (SearchResult r in ds.FindAll()) names.Add(r.Path);
    return Results.Ok(names);
});

app.Run();
