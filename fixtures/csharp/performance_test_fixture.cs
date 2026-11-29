// FIXTURE-RULES: DEEP_NESTING, HIGH_COMPLEXITY, NESTED_LOOP_SAME_COLLECTION, QUERY_IN_LOOP, LOOP_INVARIANT_WORK, LINEAR_LOOKUP_IN_LOOP
// DEEP_NESTING / HIGH_COMPLEXITY are focus quality; the four loop rules are focus performance.
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

public class PerfService
{
    private readonly AppDbContext _db;
    private readonly HttpClient _http;
    private readonly IDbConnection _conn;
    private static readonly string[] Allowed = { "a", "b" };

    public void Deep(int a, int b, int c, int d, int e)
    {
        if (a > 0)
        {
            foreach (var x in Items)
            {
                while (b > 0)
                {
                    try
                    {
                        if (c > 0) // EXPECT: DEEP_NESTING
                        {
                            b--;
                        }
                    }
                    catch { }
                }
            }
        }
    }

    public void ShallowElseIf(int a)
    {
        if (a == 1) { } else if (a == 2) { } else if (a == 3) { } else if (a == 4) { } else if (a == 5) { if (a > 0) { } }
    }

    public int Complex(int a) // EXPECT: HIGH_COMPLEXITY
    {
        if (a == 1 && a > 0) return 1;
        if (a == 2 || a < 0) return 2;
        if (a == 3) return 3;
        if (a == 4) return 4;
        if (a == 5) return 5;
        if (a == 6) return 6;
        if (a == 7) return 7;
        if (a == 8) return 8;
        if (a == 9) return 9;
        if (a == 10) return 10;
        if (a == 11) return 11;
        if (a == 12) return 12;
        return a > 13 ? 13 : 14;
    }

    public int Simple(int a)
    {
        if (a == 1) return 1;
        return a == 2 ? 2 : 3;
    }

    public void Pairs(List<Order> orders, List<Customer> customers)
    {
        foreach (var a in orders)
        {
            foreach (var b in orders) // EXPECT: NESTED_LOOP_SAME_COLLECTION
            {
                if (a.Id != b.Id) { }
            }
            foreach (var c in customers) { }
        }
        for (int i = 0; i < orders.Count; i++)
        {
            for (int j = i + 1; j < orders.Count; j++) { } // EXPECT: NESTED_LOOP_SAME_COLLECTION
        }
    }

    public async Task NPlusOne(List<int> ids)
    {
        var all = await _db.Users.Where(u => ids.Contains(u.Id)).ToListAsync();
        foreach (var id in ids)
        {
            var u = await _db.Users.FirstOrDefaultAsync(x => x.Id == id); // EXPECT: QUERY_IN_LOOP
            var again = await _db.Users.FirstOrDefaultAsync(x => x.Id == id);
        }
        foreach (var id in ids)
        {
            var row = _conn.QueryFirstOrDefault<User>("select * from Users where Id = @id", new { id }); // EXPECT: QUERY_IN_LOOP
        }
        foreach (var id in ids)
        {
            var res = await _http.GetAsync($"https://api.example.com/users/{id}"); // EXPECT: QUERY_IN_LOOP
        }
        ids.ForEach(id => _db.Users.Find(id)); // EXPECT: QUERY_IN_LOOP
        foreach (var u in all)
        {
            var first = u.Roles.FirstOrDefault();
            var n = u.Roles.Count();
        }
        int attempt = 0;
        while (attempt < 3)
        {
            var r = await _http.GetAsync("https://api.example.com/health");
            attempt++;
        }
        foreach (var id in await _db.Users.Select(u => u.Id).ToListAsync()) { }
        foreach (var batch in ids.Chunk(500))
        {
            var rows = await _db.Users.Where(u => batch.Contains(u.Id)).ToListAsync();
        }
    }

    public string Invariant(List<string> names, List<string> words)
    {
        string csv = "";
        var sb = new StringBuilder();
        foreach (var n in names)
        {
            csv += n + ","; // LOOP_INVARIANT_WORK only without practices (STRING_CONCAT_IN_LOOP covers it)
            var local = "";
            local += n;
            sb.Append(n);
            var rx = new Regex("^[a-z]+$"); // EXPECT: LOOP_INVARIANT_WORK
            var dyn = new Regex(n);
            if (Regex.IsMatch(n, "^x")) { }
        }
        int total = 0;
        foreach (var n in names) { total += n.Length; }
        for (int i = 0; i < words.Count(); i++) { } // EXPECT: LOOP_INVARIANT_WORK
        for (int i = 0; i < words.Count; i++) { }
        return csv;
    }

    public void Lookups(List<int> ids, HashSet<int> idSet, string name, List<string> tags)
    {
        var seen = new List<int>();
        foreach (var x in Items)
        {
            if (ids.Contains(x.Id)) { } // EXPECT: LINEAR_LOOKUP_IN_LOOP
            if (seen.Contains(x.Id)) { } // EXPECT: LINEAR_LOOKUP_IN_LOOP
            if (idSet.Contains(x.Id)) { }
            if (name.Contains("a")) { }
            if (Allowed.Contains(x.Name)) { }
            var q = _db.Users.Where(u => tags.Contains(u.Tag)).ToList(); // EXPECT: QUERY_IN_LOOP
            seen.Add(x.Id);
        }
        if (ids.Contains(3)) { }
        var top = new List<string>();
        var empty = new List<string>();
        foreach (var x in Items)
        {
            if (top.Count < 10 && !top.Contains(x.Name)) top.Add(x.Name);
            if (empty.Count > 0 && empty.Contains(x.Name)) { } // EXPECT: LINEAR_LOOKUP_IN_LOOP
        }
    }

    private List<Item> Items { get; set; }
}
