// FIXTURE-RULES: CMD_INJ
// Round-2 variants: the same flows as taint_objects_fixture written with different syntax.
const express = require('express');
const { exec, execSync } = require('child_process');
const app = express();

// ---- nested + renamed destructuring with defaults
app.get('/d1', (req, res) => {
  const { query: { host: target = 'x', port = '22' }, body: { extra: [first] = [] } } = req;
  exec(`ping ${target}`); // EXPECT: CMD_INJ
  exec(first); // EXPECT: CMD_INJ
});
app.get('/d1-safe', (req, res) => {
  const { query: { host: target = 'x' } } = req;
  const fixed = 'localhost';
  exec(`ping ${fixed}`);
});
app.get('/d2', ({ query: { cmd } }, res) => {
  exec(cmd); // EXPECT: CMD_INJ
});
app.get('/d2-safe', ({ query: { cmd } }, res) => {
  if (!['uptime', 'date'].includes(cmd)) return res.sendStatus(400);
  exec(cmd);
});
app.post('/d3', (req, res) => {
  const [a, , b = 'z'] = req.body.parts;
  exec(b); // EXPECT: CMD_INJ
});

// ---- getters / setters / static members / class fields / arrow properties
class Job {
  static last = null;
  raw = '';
  _name = '';
  set name(v) { this._name = v; }
  get name() { return this._name; }
  run = () => { exec(this.raw); }; // EXPECT: CMD_INJ
  static make(req) { const j = new Job(); j.raw = req.query.job; return j; }
  runNamed() { exec(this.name); } // EXPECT: CMD_INJ
}
app.get('/c1', (req, res) => { Job.make(req).run(); });
app.get('/c2', (req, res) => { const j = new Job(); j.name = req.query.n; j.runNamed(); });
app.get('/c3-safe', (req, res) => { const j = new Job(); j.name = 'static'; j.runNamed(); });
class Holder {
  #secret = 'echo hi';
  go() { exec(this.#secret); }
}
app.get('/c4-safe', (req, res) => new Holder().go());

// ---- helpers two levels deep, declared after use
app.get('/h1', (req, res) => { outer(req.query.x); });
function outer(v) { inner(`run ${v}`); }
function inner(s) { exec(s); } // EXPECT: CMD_INJ
app.get('/h2-safe', (req, res) => { outer2(req.query.x); });
function outer2(v) { inner2(String(v).replace(/[^a-z]/g, '')); }
function inner2(s) { execSync(s); }

// ---- function expressions / callbacks by name / .then / async-await
const runIt = function (cmd) { exec(cmd); }; // EXPECT: CMD_INJ
app.get('/f1', (req, res) => runIt(req.query.c));
function handler(req, res) { exec(req.query.c); } // EXPECT: CMD_INJ
app.get('/f2', handler);
function mapper(v) { return v + '!'; }
app.get('/f3', (req, res) => { const out = [req.query.a].map(mapper); exec(out[0]); }); // EXPECT: CMD_INJ
app.get('/f4', (req, res) => { [req.query.a, req.query.b].forEach((c) => exec(c)); }); // EXPECT: CMD_INJ
app.get('/f4-safe', (req, res) => { ['ls', 'date'].forEach((c) => exec(c)); });
app.get('/f5', async (req, res) => {
  const v = await Promise.resolve(req.query.c);
  exec(v); // EXPECT: CMD_INJ
});
app.get('/f6', (req, res) => {
  Promise.resolve(req.query.c).then((v) => exec(v)); // EXPECT: CMD_INJ
});
app.get('/f7', (req, res) => {
  fetchName(req.query.id).then(runIt);
});
async function fetchName(id) { return `x ${id}`; }
app.get('/f8', async (req, res) => {
  const items = req.body.items.filter((i) => i).flatMap((i) => [i, i]);
  items.reduce((acc, c) => { exec(c); return acc; }, 0); // EXPECT: CMD_INJ
});
app.get('/f9-safe', async (req, res) => {
  const items = req.body.items.map((i) => Number(i));
  items.forEach((c) => exec(c));
});

// ---- Map / Set / spread / entries / round trips
app.get('/m1', (req, res) => {
  const m = new Map(); m.set('k', req.query.v);
  exec(m.get('k')); // EXPECT: CMD_INJ
});
app.get('/m2', (req, res) => {
  const s = new Set([...req.query.list]);
  for (const c of s) exec(c); // EXPECT: CMD_INJ
});
app.get('/m3', (req, res) => {
  const o = Object.fromEntries(Object.entries(req.query));
  exec(o.cmd); // EXPECT: CMD_INJ
});
app.get('/m4', (req, res) => {
  const copy = JSON.parse(JSON.stringify({ c: req.query.c }));
  exec(copy.c); // EXPECT: CMD_INJ
});
app.get('/m5', (req, res) => {
  const parts = req.query.c.split(',');
  exec(parts.join(' ')); // EXPECT: CMD_INJ
});
app.get('/m6', (req, res) => {
  const enc = Buffer.from(req.query.c, 'base64').toString('utf8');
  exec(enc); // EXPECT: CMD_INJ
});
app.get('/m7-safe', (req, res) => {
  const o = Object.fromEntries([['cmd', 'date']]);
  exec(o.cmd);
});

// ---- template literals nested / loops / control flow
app.get('/t1', (req, res) => {
  let acc = '';
  for (const k of ['a', 'b']) { acc += `${k}=${req.query[k]};`; }
  exec(`env ${acc}`); // EXPECT: CMD_INJ
});
app.get('/t2', (req, res) => {
  let c;
  try { c = JSON.parse(req.query.j).cmd; } catch (e) { c = 'x'; } finally { }
  exec(c); // EXPECT: CMD_INJ
});
app.get('/t3', (req, res) => {
  let c = 'date';
  switch (req.query.mode) { case 'a': c = req.query.cmd; break; default: break; }
  exec(c); // EXPECT: CMD_INJ
});
app.get('/t4', (req, res) => {
  const c = req.query?.cmd ?? 'date';
  exec(c); // EXPECT: CMD_INJ
});
app.get('/t5-safe', (req, res) => {
  let c = req.query.cmd;
  c = 'date';
  exec(c);
});
app.get('/t6-safe', (req, res) => {
  let c = req.query.cmd;
  switch (c) { case 'a': exec('date'); break; case 'b': exec('uptime'); break; }
});

// ---- options built with spread / merge / conditional keys / factory
const defaults = { shell: false };
function makeOpts(extra) { return { ...defaults, ...extra }; }
app.get('/o1', (req, res) => {
  const opts = makeOpts({ cmd: req.query.c });
  exec(opts.cmd); // EXPECT: CMD_INJ
});
app.get('/o2', (req, res) => {
  const opts = { ...defaults, ...(req.query.c ? { cmd: req.query.c } : {}) };
  exec(opts.cmd); // EXPECT: CMD_INJ
});
app.get('/o3-safe', (req, res) => {
  const opts = { ...makeOpts({ cmd: 'date' }), note: req.query.n };
  exec(opts.cmd);
});

// ---- TypeScript-like forms that parse as JS are covered in the .ts fixture
module.exports = app;
