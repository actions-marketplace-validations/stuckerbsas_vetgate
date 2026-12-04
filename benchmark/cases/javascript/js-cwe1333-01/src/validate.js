const express = require('express');
const app = express();
app.post('/signup', (req, res) => {
  if (/^(\w+\s?)*$/.test(req.body.name)) {
    return res.send('ok');
  }
  res.status(400).send('bad');
});
