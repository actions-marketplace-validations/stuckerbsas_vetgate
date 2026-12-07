// FIXTURE-RULES: INSECURE_COOKIE, HARDCODED_SECRET, CERT_VALIDATION_DISABLED, PATH_TRAVERSAL, CODE_INJECTION, MASS_ASSIGNMENT_ROLE, SQL_INJ
// Round-2 capabilities with vulnerable and hard-safe twins (own code, names deliberately different from the practice sets).
const https = require('node:https');
const vm = require('node:vm');
const { resolve } = require('node:path');
const { ipcMain } = require('electron');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const knex = require('knex');
const express = require('express');
const app = express();

// ---- cookie options built in helpers
function baseOpts() { return { path: '/', sameSite: 'lax' }; }
function withTtl(o, days) { o.maxAge = days * 86400; return o; }
app.post('/login', (req, res) => {
  res.cookie('session_id', 'abc', withTtl(baseOpts(), 7)); // EXPECT: INSECURE_COOKIE
});
function hardenedOpts() { const o = baseOpts(); o.httpOnly = true; o.secure = true; return o; }
app.post('/login2', (req, res) => {
  res.cookie('session_id', 'abc', withTtl(hardenedOpts(), 7));
});
app.post('/theme', (req, res) => { res.cookie('theme', 'dark', baseOpts()); });
app.post('/login3', (req, res) => {
  const opts = { ...baseOpts(), ...req.app.locals.cookieDefaults };
  res.cookie('session_id', 'abc', opts);
});

// ---- hard-coded connection password defined away from the call
const creds = { user: 'app', password: 'S3cret-literal' };
function dbSettings() { return { host: '127.0.0.1', ...creds }; }
const db = knex({ client: 'pg', connection: dbSettings() }); // EXPECT: HARDCODED_SECRET
const okCreds = { user: 'app', password: process.env.DB_PASSWORD };
const db2 = knex({ client: 'pg', connection: { host: 'x', ...okCreds } });

// ---- TLS options that are hardened on the way to the agent
function permissive() { return { rejectUnauthorized: false, keepAlive: true }; } // EXPECT: CERT_VALIDATION_DISABLED
const agentBad = new https.Agent(permissive());
function permissive2() { return { rejectUnauthorized: false, keepAlive: true }; }
function harden(o) { o.rejectUnauthorized = true; return o; }
const agentOk = new https.Agent(harden(permissive2()));

// ---- getter / static runtime file APIs
class Locator {
  constructor() { this.rel = ''; }
  pick(p) { this.rel = p; return this; }
  get full() { return resolve('/srv/assets', this.rel); }
}
app.get('/asset', (req, res) => {
  const loc = new Locator().pick(req.query.p);
  Bun.file(loc.full); // EXPECT: PATH_TRAVERSAL
});

// ---- Electron IPC payload reaching vm
class Engine {
  compile(e) { this.pending = e; return this; }
  run() { return vm.runInContext(this.pending, vm.createContext({})); } // EXPECT: CODE_INJECTION
}
const engine = new Engine();
function onEval(_event, payload) { engine.compile(payload.expr).run(); }
ipcMain.handle('eval', onEval);
class FixedEngine {
  run() { return vm.runInContext('1 + 1', vm.createContext({})); }
}

// ---- mass assignment through a loop over request fields
const prisma = { user: { update: async () => null } };
const USER_COLUMNS = { name: 'text', bio: 'text', role: 'text' };
function copyAll(form) {
  const out = {};
  for (const [k, v] of Object.entries(form)) { out[k] = String(v).trim(); }
  return out;
}
const ROLE_SAFE_FIELDS = ['name', 'bio'];
function copyAllowed(form) {
  const out = {};
  for (const k of ROLE_SAFE_FIELDS) { out[k] = String(form[k]).trim(); }
  return out;
}
app.post('/profile', async (req, res) => {
  await prisma.user.update({ where: { id: 1 }, data: copyAll(req.body) }); // EXPECT: MASS_ASSIGNMENT_ROLE
  await prisma.user.update({ where: { id: 1 }, data: copyAllowed(req.body) });
});

// ---- SQL text built in steps and prepared later (better-sqlite3 style)
function tidy(v) { return decodeURIComponent(encodeURIComponent(String(v).trim())); }
app.get('/search', (req, res) => {
  const t = tidy(req.query.q);
  let sql = `SELECT * FROM items WHERE name LIKE '%${t}%'`;
  sql += ' ORDER BY name';
  res.json(sqlite.prepare(sql).all()); // EXPECT: SQL_INJ
});
app.get('/search-safe', (req, res) => {
  const t = tidy(req.query.q);
  const sql = 'SELECT * FROM items WHERE name LIKE ? ORDER BY name';
  res.json(sqlite.prepare(sql).all(`%${t}%`));
});
const roleService = { update: (b) => b, role: 'x' };
app.post('/svc', async (req, res) => { await roleService.update(req.body); new Map().set('role', req.body); res.end(); });
