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

app.post("/search", async (req, res) => {
  const filter = {};
  filter.title = req.body.title;
  const docs = await User.find(filter); // EXPECT: NOSQL_INJ
  const named = { name: req.body.name };
  const byName = await User.find(named); // EXPECT: NOSQL_INJ
  const byTag = await User.count({ tags: req.query.tag }); // EXPECT: NOSQL_INJ
  const removed = await User.remove(req.query.cond); // EXPECT: NOSQL_INJ
  const clean = {};
  clean.title = String(req.body.title);
  const ok = await User.find(clean); // SAFE: coerced
  const fixed = { title: "news" };
  const ok2 = await User.find(fixed); // SAFE: constant filter
  const counted = await User.count({ tags: "fixed" }); // SAFE: constant
  const id = req.body.id;
  if (typeof id !== "string") return res.status(400).end();
  const checked = await User.update({ _id: id }, { $set: { seen: true } }); // SAFE: typeof checked
  const sig = require("crypto").createHmac("sha256", "k").update(req.body); // SAFE: hmac, not a query
  res.json({ docs, byName, byTag, removed, ok, ok2, counted, checked, sig });
});

app.get("/products", async (req, res) => {
  const q = "SELECT item FROM product WHERE category = '" + req.params.category + "'";
  const all = await db.any(q); // EXPECT: SQL_INJ
  const one = await db.task((t) => t.one(q)); // EXPECT: SQL_INJ
  const viaObj = await db.query({ sql: "SELECT * FROM books WHERE author = " + req.query.author }); // EXPECT: SQL_INJ
  const bound = await db.query({ sql: "SELECT * FROM books WHERE author = ?", values: [req.query.author] }); // SAFE: bound
  const safe = await db.one("SELECT * FROM product WHERE id = $1", [req.params.id]); // SAFE: placeholder
  const picked = [1, 2].some((x) => x > 1); // SAFE: not SQL
  res.json({ all, one, viaObj, bound, safe, picked });
});
