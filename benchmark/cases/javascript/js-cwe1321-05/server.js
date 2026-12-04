const express = require('express');
const app = express();
app.use(express.json());
const store = new Map();

app.post('/kv', (req, res) => {
  store.set(String(req.body.key), req.body.value);
  res.json({ ok: true });
});

app.listen(3000);
