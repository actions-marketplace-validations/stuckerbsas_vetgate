const express = require('express');
const app = express();
app.use(express.json());

const OPS = {
  add: (a, b) => a + b,
  sub: (a, b) => a - b,
  mul: (a, b) => a * b,
};

app.post('/calc', (req, res) => {
  const op = OPS[req.body.op];
  if (!op) return res.status(400).json({ error: 'unknown op' });
  res.json({ result: op(Number(req.body.a), Number(req.body.b)) });
});

app.listen(3000);
