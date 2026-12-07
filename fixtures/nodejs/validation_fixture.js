// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL, SSRF, SQL_INJ
// Standard validations must kill the flow wherever the value travels; the unvalidated twin must still fire.
const express = require('express');
const path = require('path');
const fs = require('fs');
const axios = require('axios');
const { exec } = require('child_process');
const { z } = require('zod');
const Joi = require('joi');
const Ajv = require('ajv');
const { Pool } = require('pg');
const app = express();
const pool = new Pool();
const ALLOWED = new Set(['uptime', 'date']);
const HOSTS = ['api.example.com', 'cdn.example.com'];

// ---- value stored in an object / field / collection, validated, read back
app.get('/s1', (req, res) => {
  const job = { cmd: req.query.cmd };
  if (!ALLOWED.has(job.cmd)) return res.sendStatus(400);
  exec(job.cmd);
});
app.get('/s1-bad', (req, res) => {
  const job = { cmd: req.query.cmd };
  exec(job.cmd); // EXPECT: CMD_INJ
});
app.get('/s2', (req, res) => {
  const list = [req.query.cmd];
  if (!ALLOWED.has(list[0])) return res.sendStatus(400);
  exec(list[0]);
});
app.get('/s3', (req, res) => {
  const m = new Map(); m.set('c', req.query.cmd);
  const c = m.get('c');
  if (!ALLOWED.has(c)) return res.sendStatus(400);
  exec(c);
});

// ---- same-file helpers: returns clean value / bool / throws
function pickCmd(v) { return ALLOWED.has(v) ? v : 'date'; }
function isOk(v) { return ALLOWED.has(v); }
function assertOk(v) { if (!ALLOWED.has(v)) throw new Error('bad'); }
function cleanName(v) { return path.basename(String(v)); }
app.get('/h1', (req, res) => { exec(pickCmd(req.query.cmd)); });
app.get('/h2', (req, res) => { if (!isOk(req.query.cmd)) return res.sendStatus(400); exec(req.query.cmd); });
app.get('/h3', (req, res) => { assertOk(req.query.cmd); exec(req.query.cmd); });
app.get('/h4', (req, res) => { res.sendFile(path.join('/srv/files', cleanName(req.query.f))); });
app.get('/h2-bad', (req, res) => { if (isOk(req.query.cmd)) { /* nothing */ } exec(req.query.cmd); }); // EXPECT: CMD_INJ
app.get('/h5-bad', (req, res) => { res.sendFile(path.join('/srv/files', req.query.f)); }); // EXPECT: PATH_TRAVERSAL

// ---- schema validators
const schema = z.object({ cmd: z.enum(['uptime', 'date']) });
app.post('/z1', (req, res) => { const { cmd } = schema.parse(req.body); exec(cmd); });
const sch2 = Joi.object({ cmd: Joi.string().valid('uptime', 'date').required() });
app.post('/j1', (req, res) => { const v = Joi.attempt(req.body, sch2); exec(v.cmd); });
app.post('/j2', (req, res) => { const { value } = sch2.validate(req.body); exec(value.cmd); });
const sch3 = z.object({ id: z.string().uuid() });
app.get('/z2', async (req, res) => { const { id } = sch3.parse(req.query); await axios.get(`https://api.example.com/items/${id}`); });
const ajv = new Ajv();
const check = ajv.compile({ type: 'object', properties: { cmd: { enum: ['uptime', 'date'] } }, required: ['cmd'] });
app.post('/a1', (req, res) => { if (!check(req.body)) return res.sendStatus(400); exec(req.body.cmd); });
const sch4 = z.object({ cmd: z.string() });
app.post('/z3-bad', (req, res) => { const { cmd } = sch4.parse(req.body); exec(cmd); }); // EXPECT: CMD_INJ

// ---- early-return guards of each sink class
app.get('/g1', (req, res) => {
  const u = req.query.u;
  if (!HOSTS.includes(new URL(u).hostname)) return res.sendStatus(400);
  axios.get(u);
});
app.get('/g1-bad', (req, res) => { axios.get(req.query.u); }); // EXPECT: SSRF
app.get('/g2', (req, res) => {
  const f = req.query.f;
  const full = path.resolve('/srv/files', f);
  if (!full.startsWith('/srv/files/')) return res.sendStatus(400);
  res.sendFile(full);
});
app.get('/g3', (req, res) => {
  const f = req.query.f;
  if (!/^[a-z0-9_-]+\.txt$/.test(f)) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join('/srv/files', f)));
});
app.get('/g4-bad', async (req, res) => {
  res.json(await pool.query(`SELECT * FROM t WHERE id = ${req.query.id}`)); // EXPECT: SQL_INJ
});
