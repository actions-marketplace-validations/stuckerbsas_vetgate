const express = require('express');
const { Loader } = require('../lib/loader');
const loader = new Loader('/srv/icons');
const app = express();

app.get('/icons/:pkg/*', (req, res) => {
  const filePath = loader.resolveIcon(req.originalUrl);
  if (filePath) return res.sendFile(filePath);
  res.sendStatus(404);
});

module.exports = app;
