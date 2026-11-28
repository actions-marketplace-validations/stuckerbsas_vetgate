// FIXTURE-RULES: CMD_INJ, CODE_INJECTION, SQL_INJ, NOSQL_INJ
const express = require("express");
const { exec, execFile, spawn } = require("child_process");
const cp = require("node:child_process");
const vm = require("vm");
const mongoose = require("mongoose");

const app = express();
const TABLE = "users";

// ---------------- CMD_INJ
app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.send(out)); // EXPECT: CMD_INJ
});

app.post("/convert", (req, res) => {
  const file = req.body.file;
  cp.execSync("convert " + file + " out.png"); // EXPECT: CMD_INJ
  res.sendStatus(204);
});

app.post("/shell-args", (req, res) => {
  spawn("git", ["log", req.body.ref], { shell: true }); // EXPECT: CMD_INJ
  res.end();
});

app.post("/safe-args", (req, res) => {
  execFile("git", ["log", "--oneline", req.body.ref]); // SAFE: argument array, no shell
  exec("git --version"); // SAFE: constant
  res.end();
});

// Not child_process: RegExp.exec must not be confused with child_process.exec
const re = /a(b)/;
re.exec("ab");

// ---------------- CODE_INJECTION
app.post("/calc", (req, res) => {
  res.json({ v: eval(req.body.expr) }); // EXPECT: CODE_INJECTION
});

app.post("/fn", ({ body }, res) => {
  const f = new Function("x", body.code); // EXPECT: CODE_INJECTION
  res.json({ v: f(1) });
});

app.post("/sandbox", (req, res) => {
  res.json({ v: vm.runInNewContext(req.body.script, {}) }); // EXPECT: CODE_INJECTION
});

setTimeout(() => console.info("tick"), 1000); // SAFE: function

// ---------------- SQL_INJ
app.get("/users", async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`); // EXPECT: SQL_INJ
  res.json(rows);
});

app.get("/sort", async (request, reply) => {
  const sql = "SELECT id FROM orders ORDER BY " + request.query.sort;
  const r = await pool.query(sql); // EXPECT: SQL_INJ
  reply.send(r.rows);
});

app.get("/raw", async (req, res) => {
  await knex.raw(`UPDATE accounts SET plan = '${req.body.plan}' WHERE id = 1`); // EXPECT: SQL_INJ
  res.end();
});

app.get("/safe-sql", async (req, res) => {
  await pool.query("SELECT * FROM users WHERE id = $1", [req.query.id]); // SAFE: placeholder
  await pool.query(`SELECT * FROM ${TABLE} WHERE id = $1`, [req.query.id]); // SAFE: constant table
  await prisma.$queryRaw`SELECT * FROM users WHERE id = ${req.query.id}`; // SAFE: tagged template
  await sql`select * from users where id = ${req.query.id}`; // SAFE: tagged template
  res.end();
});

// ---------------- NOSQL_INJ
app.post("/login", async (req, res) => {
  const user = await User.findOne(req.body); // EXPECT: NOSQL_INJ
  const byName = await User.findOne({ username: req.body.username, password: req.body.password }); // EXPECT: NOSQL_INJ
  const safe = await User.findOne({ username: String(req.body.username) }); // SAFE: coerced
  const items = [1, 2, 3].find((x) => x === 2); // SAFE: Array.find
  res.json({ ok: !!user || !!byName || !!safe || items });
});
