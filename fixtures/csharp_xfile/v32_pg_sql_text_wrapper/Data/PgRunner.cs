using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace App.Data {
  public class PgRunner {
    private readonly NpgsqlDataSource _ds;
    public PgRunner(NpgsqlDataSource ds) { _ds = ds; }
    public async Task<long> CountAsync(string text) {
      await using var cmd = _ds.CreateCommand(text); // EXPECT: SQL_INJ
      return (long)(await cmd.ExecuteScalarAsync() ?? 0L);
    }
  }
}
