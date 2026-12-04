const router = require('express').Router();
router.post('/t', (req, res) => {
  if (/^[a-z0-9_]{3,20}$/.test(req.body.user)) return res.send('ok');
  res.status(400).end();
});
module.exports = router;
