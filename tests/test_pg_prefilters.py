"""PostgreSQL sinks whose file has no other SQL signal: the pre-filters must still let the SQL rule run.

Node: findings are identical with and without the pre-filters. C#: the lone sink spelling (target-typed batch command,
ExecuteScalar only) is reported, so the sink-hint list covers it."""
import os

from vetgate.languages import csharp, nodejs

JS = {
    "lit.ts": "import { sql } from 'kysely';\nimport express from 'express';\nconst app = express();\n"
              "app.get('/x', async (req, res) => { const q = sql.lit(req.query.v); res.json(await db.execute(q)); });\n",
    "copy.js": "const { from } = require('pg-copy-streams');\nconst express = require('express');\nconst app = express();\n"
               "app.get('/x', (req, res) => { client.query(from(`COPY ${req.query.t} FROM STDIN`)); res.send('ok'); });\n",
    "set.js": "const express = require('express');\nconst app = express();\n"
              "app.get('/x', async (req, res) => { await client.query(`SET search_path TO ${req.query.s}`); res.send('ok'); });\n",
    "raw.ts": "import { sql } from 'drizzle-orm';\nimport express from 'express';\nconst app = express();\n"
              "app.get('/x', async (req, res) => { res.json(await db.execute(sql.raw(req.query.q as string))); });\n",
}
CS = {
    "BatchInit.cs": "using Npgsql; using Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase { NpgsqlDataSource _ds;\n"
                    "[HttpGet] public async Task<object> G([FromQuery] string x) { await using var b = _ds.CreateBatch(); "
                    "b.BatchCommands.Add(new(\"DELETE FROM t WHERE a = '\" + x + \"'\")); return await b.ExecuteScalarAsync(); } }\n",
    "TypedNew.cs": "using Npgsql; using Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase { NpgsqlDataSource _ds;\n"
                   "[HttpGet] public object G([FromQuery] string x) { NpgsqlBatchCommand c = new(\"DELETE FROM t WHERE a = '\" + x + \"'\"); return c; } }\n",
}


def _sql(mod, path):
    found, _ = mod.analyze(path, path.read_bytes(), ["security"], {})
    return sorted((f["rule"], f["line"], f["severity"]) for f in found if f["rule"] == "SQL_INJ")


def test_node_prefilters_keep_lone_pg_sinks(tmp_path):
    for name, text in JS.items():
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        os.environ.pop("VETGATE_NO_PREFILTER", None)
        on = _sql(nodejs, p)
        os.environ["VETGATE_NO_PREFILTER"] = "1"
        try:
            off = _sql(nodejs, p)
        finally:
            os.environ.pop("VETGATE_NO_PREFILTER", None)
        assert on and on == off, name


def test_csharp_hints_cover_lone_pg_sinks(tmp_path):
    for name, text in CS.items():
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        assert _sql(csharp, p), name


MAP_SHAPES = """const express = require('express');
const pool = require('./pool');
const COLUMNS = Object.freeze({ title: 'b.title', pages: 'b.page_count' });
const router = express.Router();
router.get('/a', async (req, res) => {
  const field = req.query.by;
  const a = Object.prototype.hasOwnProperty.call(COLUMNS, field) ? field : 'title';
  const b = Object.hasOwn(COLUMNS, field) ? field : 'title';
  const c = field in COLUMNS ? field : 'title';
  const d = COLUMNS.hasOwnProperty(field) ? field : 'title';
  await pool.query(`SELECT 1 FROM books ORDER BY ${a}, ${b}, ${c}, ${d}`);
  await pool.query(`SELECT 1 FROM books ORDER BY ${field}`);
  res.end();
});
"""


def test_key_of_fixed_map_check_cleans_the_picked_value(tmp_path):
    p = tmp_path / "map.js"
    p.write_text(MAP_SHAPES, encoding="utf-8")
    found, _ = nodejs.analyze(p, p.read_bytes(), ["security"], {})
    medium_up = sorted(f["line"] for f in found if f["rule"] == "SQL_INJ" and f["severity"] in {"medium", "high"})
    assert medium_up == [12]  # only the unchecked value
