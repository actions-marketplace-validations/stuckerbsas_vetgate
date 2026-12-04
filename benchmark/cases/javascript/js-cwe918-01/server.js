const express = require('express');
const app = express();

app.get('/preview', async (req, res) => {
  const r = await fetch(req.query.url);
  res.type('text/plain').end(await r.text());
});

app.listen(3000);
