// FIXTURE-RULES: SQL_INJ, OPEN_REDIRECT, XSS_RAW_HTML, SSRF, CERT_VALIDATION_DISABLED, WEAK_CRYPTO, JWT_VALIDATION_DISABLED, CODE_INJECTION
// FIXTURE-MIN-SEVERITY: medium
// Handlers registered by name, helper-assembled values and configuration folded from constants.
const restify = require('restify');
const { Worker } = require('bullmq');
const { Pool } = require('pg');
const axios = require('axios');
const https = require('https');
const crypto = require('crypto');
const vm = require('node:vm');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const { defineEventHandler, getCookie } = require('h3');

const server = restify.createServer({});
const pool = new Pool({});

// redirect: the target is not the status code and not the continuation; a scheme-only regex test does not validate it
function dest(p) { const d = decodeURIComponent(p).trim(); if (/^https?:\/\//i.test(d)) { return d; } return '/' + d; }
server.get('/go/:x', (req, res, next) => { res.redirect(302, dest(req.params.x), next); }); // EXPECT: OPEN_REDIRECT
function safeDest(p) { const d = String(p); if (!/^\/[a-z0-9\/]*$/.test(d)) { return '/'; } return d; }
server.get('/go2/:x', (req, res, next) => { res.redirect(302, safeDest(req.params.x), next); });

// queue handler registered by name, with an options object after it
function conds(f) { const parts = []; for (const [k, v] of Object.entries(f)) { parts.push(`${k} = '${String(v).trim()}'`); } return parts; }
async function loadRows(job) { const { tenant, ...filters } = job.data; return pool.query(['select 1', ...conds(filters)].join(' AND '), [tenant]); } // EXPECT: SQL_INJ
new Worker('jobs-a', loadRows, { concurrency: 2 });

// handler return value as the response body
const page = defineEventHandler((event) => { const n = getCookie(event, 'v'); return ['<h1>', n, '</h1>'].join(''); }); // EXPECT: XSS_RAW_HTML

// client factory with a caller-chosen origin; protocol check is not a host check
function mk(origin) { return axios.create({ baseURL: origin }); }
mk(String(process.argv[2]));
const resolvers = { Query: { preview: async (_p, args) => { const c = axios.create({ baseURL: args.url }); return c.get('/'); } } }; // EXPECT: SSRF

// certificate checks switched off by a constant configuration flag
const upstream = { trustAny: true };
function agentFor(cfg) { return new https.Agent({ rejectUnauthorized: !cfg.trustAny }); } // EXPECT: CERT_VALIDATION_DISABLED
agentFor(upstream);

// digest algorithm held in a configuration object
const cfgDigest = { algorithm: 'md5' };
function storePassword(pw, pepper) { const h = crypto.createHash(cfgDigest.algorithm); h.update(pepper); h.update(pw); return h.digest('hex'); } // EXPECT: WEAK_CRYPTO

// socket.io handshake token only decoded
const io = new Server();
io.use((socket, next) => { const t = socket.handshake.auth.token; const claims = jwt.decode(t); socket.data.user = claims; next(); }); // EXPECT: JWT_VALIDATION_DISABLED

// vm.Script fed by a queue job through helper and loop
function compile(rule) { return new vm.Script(`(${rule.expression})`); } // EXPECT: CODE_INJECTION
async function evalAll(job) { for (const rule of job.data.rules) { compile(rule); } }
new Worker('jobs-b', evalAll, {});

// a cache key over a connection config is not password hashing, even when the function receives credentials
function clientKey(credentials) { const cfg = { host: credentials.host }; return crypto.createHash('sha1').update(JSON.stringify(cfg)).digest('base64'); }
