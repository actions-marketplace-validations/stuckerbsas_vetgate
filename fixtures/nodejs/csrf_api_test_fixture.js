// FIXTURE-RULES: CSRF_MISSING
const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();

app.post('/items', (req, res) => {  // SAFE: no cookie session, bearer tokens
  const user = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_SECRET);
  res.json({ ok: true, user });
});
