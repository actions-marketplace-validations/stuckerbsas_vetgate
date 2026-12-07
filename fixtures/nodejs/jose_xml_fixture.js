// FIXTURE-RULES: JWT_VALIDATION_DISABLED, HARDCODED_SECRET
const jose = require('jose');
const jwt = require('jsonwebtoken');
const express = require('express');
const app = express();
app.get('/j1', async (req, res) => {
  const claims = jose.decodeJwt(req.headers['x-id-token']); // EXPECT: JWT_VALIDATION_DISABLED
  if (claims.admin) { res.send('ok'); }
});
app.get('/j2', async (req, res) => {
  const { payload } = await jose.jwtVerify(req.headers.authorization, new TextEncoder().encode('hardcoded-secret-value')); // EXPECT: HARDCODED_SECRET
  res.json(payload);
});
app.get('/j3', (req, res) => { const c = jwt.decode(req.query.t); if (c.admin) res.send('ok'); }); // EXPECT: JWT_VALIDATION_DISABLED
const KEY = new TextEncoder().encode(process.env.JWT_KEY);
app.get('/j4', async (req, res) => {
  const { payload } = await jose.jwtVerify(req.headers.authorization, KEY);
  res.json(payload);
});
app.get('/j5', async (req, res) => {
  const t = req.query.tok;
  const v = await jose.jwtVerify(t, KEY);
  const c = jose.decodeJwt(t);
  res.json({ v, c });
});
app.get('/j6', async (req, res) => {
  const t = req.query.a;
  const other = req.query.b;
  await jose.jwtVerify(other, KEY);
  const c = jose.decodeJwt(t); // EXPECT: JWT_VALIDATION_DISABLED
  res.json(c);
});
