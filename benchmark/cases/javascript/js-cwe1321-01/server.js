const express = require('express');
const app = express();
app.use(express.json());
const store = {};

app.post('/kv', (req, res) => {
  store[req.body.key] = req.body.value;
  res.json({ ok: true });
});

app.listen(3000);
