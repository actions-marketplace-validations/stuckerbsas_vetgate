const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.post('/transfer', (req, res) => {
  const user = jwt.verify(req.headers.authorization.split(' ')[1], process.env.K);
  res.json({ ok: true, user });
});
