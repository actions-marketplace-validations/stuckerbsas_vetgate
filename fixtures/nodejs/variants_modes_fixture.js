// FIXTURE-RULES: JWT_VALIDATION_DISABLED, XXE, INSECURE_RANDOM, EXCEPTION_DETAILS_IN_RESPONSE
// Round-2 variants of the value-flow modes (options, random values, error objects) written with different syntax.
const express = require('express');
const jwt = require('jsonwebtoken');
const libxml = require('libxmljs');
const crypto = require('crypto');
const app = express();
const KEY = process.env.JWT_KEY;

// ---- options: factory, spread of defaults + override, conditional key
const baseVerify = { algorithms: ['HS256'], ignoreExpiration: false };
function lenient() { return { ...baseVerify, ignoreExpiration: true }; }
function strict() { return { ...baseVerify, clockTolerance: 5 }; }
app.get('/v1', (req, res) => { res.json(jwt.verify(req.query.t, KEY, lenient())); }); // EXPECT: JWT_VALIDATION_DISABLED
app.get('/v2', (req, res) => { res.json(jwt.verify(req.query.t, KEY, strict())); });
app.get('/v3', (req, res) => {
  const opts = { ...baseVerify };
  if (req.query.lax) { opts.ignoreExpiration = true; }
  res.json(jwt.verify(req.query.t, KEY, opts)); // EXPECT: JWT_VALIDATION_DISABLED
});
app.get('/v4', (req, res) => {
  const opts = Object.assign({}, baseVerify, { algorithms: ['none'] });
  res.json(jwt.verify(req.query.t, KEY, opts)); // EXPECT: JWT_VALIDATION_DISABLED
});
app.get('/v5', (req, res) => {
  const opts = Object.assign({}, baseVerify, { algorithms: ['RS256'] });
  res.json(jwt.verify(req.query.t, KEY, opts));
});

// ---- XML parser settings
const xmlDefaults = { noent: false, nonet: true };
function xmlOpts(trusted) { return trusted ? { ...xmlDefaults, noent: true } : { ...xmlDefaults }; }
app.post('/x1', (req, res) => { res.send(libxml.parseXml(req.body, xmlOpts(true)).toString()); }); // EXPECT: XXE
app.post('/x2', (req, res) => { res.send(libxml.parseXml(req.body, { ...xmlDefaults }).toString()); });
app.post('/x3', (req, res) => {
  const o = { ...xmlDefaults };
  o.noent = true;
  res.send(libxml.parseXml(req.body, o).toString()); // EXPECT: XXE
});

// ---- random values
const POOL = 'abcdefghijklmnopqrstuvwxyz0123456789';
function rnd(n) { return Math.floor(Math.random() * n); } // EXPECT: INSECURE_RANDOM
function chars(n) { const out = []; while (out.length < n) { out.push(POOL[rnd(POOL.length)]); } return out.join(''); }
function mintToken() { return `t_${chars(24)}`; }
app.get('/r1', (req, res) => {
  const sessionToken = mintToken();
  res.json({ sessionToken });
});
app.get('/r2', (req, res) => {
  let otpCode = '';
  for (let i = 0; i < 6; i++) { otpCode += String(Math.floor(Math.random() * 10)); } // EXPECT: INSECURE_RANDOM
  res.json({ otpCode });
});
app.get('/r3', (req, res) => {
  const resetToken = crypto.randomBytes(24).toString('hex');
  res.json({ resetToken });
});
app.get('/r4', (req, res) => {
  const jitterMs = Math.random() * 100;
  res.json({ jitterMs });
});
app.get('/r5', (req, res) => {
  const pin = crypto.randomInt(0, 999999);
  res.json({ pin });
});

// ---- error objects reaching the client
function describe(err) { return { message: err.message, trace: err.stack }; }
app.get('/e1', async (req, res) => {
  try { await Promise.reject(new Error('x')); } catch (e) { res.status(500).json(describe(e)); } // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
});
app.get('/e2', (req, res) => {
  Promise.reject(new Error('x')).catch((err) => res.status(500).send(err.stack)); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
});
app.get('/e3', async (req, res) => {
  try { await Promise.reject(new Error('x')); } catch (e) { console.error(e); res.status(500).json({ error: 'internal error' }); }
});
app.get('/e4', async (req, res) => {
  try { await Promise.reject(new Error('x')); } catch (e) { res.status(e.status || 500).json({ code: e.code }); }
});
app.use((err, req, res, next) => {
  res.status(500).json({ error: { stack: err.stack } }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
});
