// FIXTURE-RULES: REGEX_INJECTION, CERT_VALIDATION_DISABLED
// Hard safe cases (regex built from input, TLS options) next to the vulnerable twin of each.
const express = require('express');
const https = require('https');
const tls = require('tls');
const axios = require('axios');
const _ = require('lodash');
const escapeStringRegexp = require('escape-string-regexp');
const app = express();

function escapeRe(s) { return String(s).replace(/[.*+?^${}()|[\]\]/g, '\$&'); }
const quote = (s) => s.replace(/[-\/\^$*+?.()|[\]{}]/g, '\$&');

app.get('/r1', (req, res) => {
  const re = new RegExp(req.query.q); // EXPECT: REGEX_INJECTION
  res.send(String(re.test('x')));
});
app.get('/r2', (req, res) => {
  const needle = req.query.q;
  res.send(String(new RegExp('^' + needle + '$').test('x'))); // EXPECT: REGEX_INJECTION
});
app.get('/r-safe1', (req, res) => {
  res.send(String(new RegExp(escapeRe(req.query.q), 'i').test('x')));
});
app.get('/r-safe2', (req, res) => {
  res.send(String(new RegExp(escapeStringRegexp(req.query.q)).test('x')));
});
app.get('/r-safe3', (req, res) => {
  res.send(String(new RegExp(_.escapeRegExp(req.query.q)).test('x')));
});
app.get('/r-safe4', (req, res) => {
  const q = String(req.query.q).slice(0, 40);
  res.send(String(new RegExp('^' + quote(q)).test('x')));
});
app.get('/r-safe5', (req, res) => {
  res.send(String('abc'.includes(req.query.q)));
});
app.get('/r-safe6', (req, res) => {
  const safe = req.query.q.replace(/[^a-z0-9]/gi, '');
  res.send(String(new RegExp(safe).test('x')));
});
app.get('/r-safe7', (req, res) => {
  const parts = { term: escapeRe(req.query.q) };
  res.send(String(new RegExp(`^${parts.term}`).test('x')));
});
app.get('/r-safe8', (req, res) => {
  const q = req.query.q;
  if (!/^[a-z0-9 ]{1,30}$/i.test(q)) return res.sendStatus(400);
  res.send(String(new RegExp(q).test('x')));
});
app.get('/r-safe9', (req, res) => {
  const q = req.query.q;
  if (!['alpha', 'beta'].includes(q)) return res.sendStatus(400);
  res.send(String(new RegExp(q).test('x')));
});

// ---- TLS
const strict = process.env.NODE_ENV === 'production';
const a1 = new https.Agent({ rejectUnauthorized: false }); // EXPECT: CERT_VALIDATION_DISABLED
axios.get('https://x', { httpsAgent: a1 });

const opts2 = { rejectUnauthorized: false }; // EXPECT: CERT_VALIDATION_DISABLED
const a2 = new https.Agent(opts2);

const opts3 = { rejectUnauthorized: false };
opts3.rejectUnauthorized = true;
const a3 = new https.Agent(opts3);

const a4 = new https.Agent({ rejectUnauthorized: strict });
const a5 = new https.Agent({ rejectUnauthorized: process.env.NODE_ENV === 'production' });
const a6 = new https.Agent({ ca: [process.env.CA_PEM], rejectUnauthorized: true });
const a7 = tls.connect({ host: 'x', port: 443, ca: process.env.CA_PEM });

function makeOpts() {
  const o = { rejectUnauthorized: false };
  o.rejectUnauthorized = true;
  return o;
}
const a8 = new https.Agent(makeOpts());

function insecureOpts() { return { rejectUnauthorized: false }; } // EXPECT: CERT_VALIDATION_DISABLED
const a9 = new https.Agent(insecureOpts());

const base = { keepAlive: true };
const a10 = new https.Agent({ ...base, rejectUnauthorized: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // EXPECT: CERT_VALIDATION_DISABLED

const allowSelfSigned = false;
const a11 = new https.Agent({ rejectUnauthorized: allowSelfSigned }); // EXPECT: CERT_VALIDATION_DISABLED
const cfg = {};
cfg.rejectUnauthorized = false; // EXPECT: CERT_VALIDATION_DISABLED
const cfg2 = {};
cfg2.rejectUnauthorized = false;
cfg2.rejectUnauthorized = true;
