const express = require('express');
const crypto = require('crypto');
const app = express();

app.post('/register', express.json(), (req, res) => {
  const digest = crypto.createHash("md5");
  digest.update(req.body.password);
  res.json({ stored: digest.digest('hex').length });
});

app.listen(3000);
