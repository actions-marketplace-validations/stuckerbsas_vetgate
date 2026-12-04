const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (err, out) => {
    if (err) return res.status(502).type('text/plain').end('unreachable');
    res.type('text/plain').end(out);
  });
});

app.listen(3000);
