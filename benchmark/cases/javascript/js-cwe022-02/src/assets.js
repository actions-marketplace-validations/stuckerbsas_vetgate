const express = require('express');
const path = require('path');
const PUBLIC = path.join(__dirname, '..', 'public');
const app = express();

app.get('/assets/:name', (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=60');
  res.sendFile(path.join(PUBLIC, req.params.name));
});

app.listen(3000);
