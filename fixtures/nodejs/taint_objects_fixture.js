// FIXTURE-RULES: CMD_INJ, SQL_INJ, SSRF, PATH_TRAVERSAL, NOSQL_INJ
// Taint inside one file: object fields, class state, helpers that reach the sink, strings and collections built in steps.
const express = require('express');
const path = require('path');
const fs = require('fs');
const axios = require('axios');
const mongoose = require('mongoose');
const { exec } = require('child_process');
const { Pool } = require('pg');

const pool = new Pool();
const app = express();
const Account = mongoose.model('Account', new mongoose.Schema({ owner: String, token: String }));

// ---- object fields: set after construction, object literals, spread, field read later
app.get('/field', (req, res) => {
  const job = {};
  job.cmd = req.query.cmd;
  exec(job.cmd); // EXPECT: CMD_INJ
});

app.get('/field-safe', (req, res) => {
  const job = {};
  job.cmd = String(parseInt(req.query.n, 10));
  job.note = req.query.note;
  exec(job.cmd);
  job.note = 'fixed';
  exec(job.note);
});

function makeJob(input) {
  return { label: 'x', cmd: input.cmd, retries: 3 };
}

app.get('/literal', (req, res) => {
  const job = { ...makeJob(req.query), retries: 5 };
  exec(job.cmd); // EXPECT: CMD_INJ
  exec(job.label);
  exec(String(job.retries));
});

// ---- class state: set in one method, used in another (receiver known from `new`)
class Thumb {
  constructor() { this.src = ''; this.width = 100; }
  configure(body) {
    this.src = String(body.file).trim();
    this.width = Number(body.width) || 100;
    return this;
  }
  command() {
    let cmd = 'convert';
    cmd += ` ${this.src}`;
    cmd += ` -resize ${this.width}`;
    return cmd;
  }
}

app.post('/thumb', (req, res) => {
  const t = new Thumb().configure(req.body);
  exec(t.command()); // EXPECT: CMD_INJ
});

class SafeThumb {
  configure(body) {
    this.width = Number(body.width) || 100;
    this.src = path.basename(String(body.file));
    return this;
  }
  command() { return `convert ${this.src} -resize ${this.width}`; }
}

app.post('/thumb-safe', (req, res) => {
  const t = new SafeThumb().configure(req.body);
  exec(t.command()); // EXPECT: CMD_INJ  (basename removes directories only; shell metacharacters in the name still run)
});

// ---- helpers: a parameter reaches the sink inside the helper (call site decides), destructured and whole request
function runTool({ tool, flags }) {
  exec(tool + ' ' + flags); // EXPECT: CMD_INJ
}

function readOwner(r) {
  return r.query.owner;
}

app.get('/tool', (req, res) => {
  runTool({ tool: 'ls', flags: req.query.flags });
});

app.get('/tool-safe', (req, res) => {
  runTool({ tool: 'ls', flags: '-la' });
});

app.get('/owner', async (req, res) => {
  const rows = await Account.find({ owner: readOwner(req) }); // EXPECT: NOSQL_INJ
  res.json(rows);
});

function sendFileOf(r, res) {
  res.sendFile(path.join('/data', r.query.name)); // EXPECT: PATH_TRAVERSAL
}

app.get('/dl', (req, res) => sendFileOf(req, res));

// ---- strings and collections built in steps
app.get('/sql', async (req, res) => {
  const where = [];
  where.push("owner = '" + req.query.owner + "'");
  where.push('active = 1');
  let sql = 'SELECT * FROM accounts WHERE ' + where.join(' AND ');
  sql += ' LIMIT 10';
  const rows = await pool.query(sql); // EXPECT: SQL_INJ
  res.json(rows);
});

app.get('/sql-safe', async (req, res) => {
  const values = [];
  let sql = 'SELECT * FROM accounts WHERE active = 1';
  if (req.query.owner) {
    values.push(req.query.owner);
    sql += ' AND owner = $' + values.length;
  }
  const [text, params] = [sql, values];
  const rows = await pool.query(text, params);
  res.json(rows);
});

function build(owner) {
  const sql = 'SELECT * FROM accounts WHERE owner = $1';
  return [sql, [owner]];
}

app.get('/sql-pair', async (req, res) => {
  const [sql, params] = build(req.query.owner);
  res.json(await pool.query(sql, params));
});

// ---- options object built in steps and handed to the client later
function requestOptions(target) {
  const opts = { method: 'GET', timeout: 3000 };
  opts.url = target;
  return opts;
}

app.get('/fetch', async (req, res) => {
  const opts = requestOptions(req.query.url);
  const r = await axios.request(opts); // EXPECT: SSRF
  res.send(String(r.status));
});

app.get('/fetch-safe', async (req, res) => {
  const opts = requestOptions('https://api.example.test/status');
  opts.params = { q: req.query.q };
  const r = await axios.request(opts);
  res.send(String(r.status));
});

// ---- the filter object reaches the query with a raw request value
function lookupOf(input) {
  return { owner: input.owner, token: String(input.token) };
}

app.post('/lookup', async (req, res) => {
  const lookup = lookupOf(req.body);
  res.json(await Account.findOne(lookup)); // EXPECT: NOSQL_INJ
});

app.post('/lookup-safe', async (req, res) => {
  const lookup = { owner: String(req.body.owner), token: String(req.body.token) };
  res.json(await Account.findOne(lookup));
});
