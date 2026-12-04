const express = require('express');
const app = express();

app.get('/user-card', async (req, res) => {
  const r = await fetch('https://api.example.com/users/' + encodeURIComponent(req.query.id));
  res.json(await r.json());
});

app.listen(3000);
