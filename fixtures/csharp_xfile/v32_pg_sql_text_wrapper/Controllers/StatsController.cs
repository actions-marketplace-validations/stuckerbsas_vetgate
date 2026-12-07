using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace App.Controllers {
  [ApiController, Route("api/stats")]
  public class StatsController : ControllerBase {
    private readonly Data.PgRunner _runner;
    public StatsController(Data.PgRunner runner) { _runner = runner; }
    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] string bucket) {
      var n = await _runner.CountAsync("SELECT count(*) FROM events WHERE bucket = '" + bucket + "'");
      return Ok(n);
    }
  }
}
