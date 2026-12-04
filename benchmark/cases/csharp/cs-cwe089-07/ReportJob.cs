using Microsoft.EntityFrameworkCore;

namespace Reports;

public class ReportJob
{
    private const string Table = "AuditLog";
    private readonly AppDbContext _db;
    public ReportJob(AppDbContext db) { _db = db; }

    public async Task<List<AuditRow>> Recent(int userId)
    {
        var baseSql = "SELECT * FROM " + Table + " WHERE Level >= 2";
        var rows = await _db.Audit.FromSqlRaw("SELECT * FROM AuditLog WHERE UserId = {0} ORDER BY At DESC", userId).ToListAsync();
        var all = await _db.Audit.FromSqlRaw(baseSql).ToListAsync();
        rows.AddRange(all.Where(a => a.UserId == userId));
        return rows;
    }
}
