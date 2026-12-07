// FIXTURE-RULES: CMD_INJ, SQL_INJ, SSRF
// Round-2 variants: callbacks passed by name, promise chains, multi-await sequences, array callbacks.
const express = require('express');
const { exec, execFile } = require('child_process');
const fs = require('fs');
const app = express();

// ---- callbacks passed by name
function runIt(c) { exec(c); } // EXPECT: CMD_INJ
function handleBody(err, data) { if (!err) { exec(data); } } // EXPECT: CMD_INJ
app.post('/cb1', (req, res) => { [req.body.cmd].forEach(runIt); res.end(); });
app.post("/cb2", (req, res) => { process.nextTick(handleBody, null, req.body.cmd); res.end(); });
function withCmd(c, done) { done(c); }
function sink3(c) { exec(c); } // EXPECT: CMD_INJ
app.post('/cb3', (req, res) => { withCmd(req.body.cmd, sink3); res.end(); });
function safeRun(c) { exec('uptime'); }
app.post('/cb4', (req, res) => { [req.body.cmd].map(safeRun); res.end(); });
function viaApply(c) { exec(c); } // EXPECT: CMD_INJ
app.post('/cb5', (req, res) => { viaApply.call(null, req.body.cmd); res.end(); });

// ---- promise chains
const getCmd = (req) => Promise.resolve(req.body.cmd);
app.post('/p1', (req, res) => { getCmd(req).then((c) => exec(c)); res.end(); }); // EXPECT: CMD_INJ
app.post('/p2', (req, res) => { Promise.resolve(req.body.cmd).then((c) => c.trim()).then((c) => exec(c)); res.end(); }); // EXPECT: CMD_INJ
app.post('/p3', (req, res) => { Promise.resolve('uptime').then((c) => exec(c)); res.end(); });
app.post('/p4', (req, res) => { Promise.all([req.body.a, req.body.b]).then(([a, b]) => exec(a + b)); res.end(); }); // EXPECT: CMD_INJ

// ---- async/await sequences
async function load(req) { return { cmd: req.body.cmd }; }
async function step2(x) { return x.cmd; }
app.post('/a1', async (req, res) => { const x = await load(req); const c = await step2(x); exec(c); res.end(); }); // EXPECT: CMD_INJ
app.post('/a2', async (req, res) => { const [c] = await Promise.all([step2({ cmd: req.body.cmd })]); exec(c); res.end(); }); // EXPECT: CMD_INJ
app.post('/a4', async (req, res) => {
  let c;
  try { c = await step2(await load(req)); } finally { res.on('close', () => {}); }
  exec(c); // EXPECT: CMD_INJ
  res.end();
});
app.post('/a5', async (req, res) => {
  for await (const c of [req.body.cmd]) { exec(c); } // EXPECT: CMD_INJ
  res.end();
});

// ---- array callbacks
app.post('/r1', (req, res) => { req.body.cmds.map((c) => exec(c)); res.end(); }); // EXPECT: CMD_INJ
app.post('/r2', (req, res) => { req.body.cmds.filter(Boolean).forEach((c) => exec(c)); res.end(); }); // EXPECT: CMD_INJ
app.post('/r3', (req, res) => { req.body.cmds.reduce((acc, c) => { exec(c); return acc; }, 0); res.end(); }); // EXPECT: CMD_INJ
app.post('/r4', (req, res) => { ['date', 'uptime'].forEach((c) => exec(c)); res.end(); });
app.post('/r5', (req, res) => { req.body.cmds.forEach((c) => exec('echo')); res.end(); });
