const express = require('express');
const path = require('path');
const PUBLIC = path.join(__dirname, '..', 'public');
const ALLOWED = new Set(['logo.png', 'app.css', 'app.js']);
const app = express();

function isAllowedAsset(name) {
  return ALLOWED.has(name);
}

app.get('/assets/:name', (req, res) => {
  if (!isAllowedAsset(req.params.name)) return res.sendStatus(404);
  res.sendFile(path.join(PUBLIC, req.params.name));
});

app.listen(3000);
