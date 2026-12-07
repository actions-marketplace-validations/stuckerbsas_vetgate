using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

using App.Models;
namespace App.Controllers {
  [ApiController, Route("api/page")]
  public class PageController : ControllerBase {
    private readonly NpgsqlDataSource _ds;
    public PageController(NpgsqlDataSource ds) { _ds = ds; }
    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] PageRequest p) {
      await using var cmd = _ds.CreateCommand("SELECT id FROM t ORDER BY id LIMIT " + p.Size + " OFFSET " + p.Skip);
      await using var rd = await cmd.ExecuteReaderAsync();
      return Ok(rd.HasRows);
    }
  }
}
