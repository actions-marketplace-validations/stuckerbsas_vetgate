using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace App.Controllers {
  [ApiController, Route("api/ping")]
  public class PingController : ControllerBase {
    private readonly Data.PgRunner _runner;
    public PingController(Data.PgRunner runner) { _runner = runner; }
    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] string q) {
      var n = await _runner.CountAsync("SELECT count(*) FROM events");
      return Ok(new { n, q });
    }
  }
}
