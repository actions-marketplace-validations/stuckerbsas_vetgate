const express = require('express');
const { execFile } = require('child_process');
const app = express();

app.get('/ping', (req, res) => {
  const host = String(req.query.host || '');
  execFile('ping', ['-c', '1', host], (err, out) => {
    if (err) return res.status(502).end('unreachable');
    res.type('text/plain').end(out);
  });
});

app.listen(3000);
