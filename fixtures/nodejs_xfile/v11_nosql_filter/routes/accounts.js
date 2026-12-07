const router = require('express').Router();
const accounts = require('../services/accounts');
router.post('/login', async (req, res) => {
  const user = await accounts.byCredentials(req.body);
  res.json({ ok: !!user });
});
module.exports = router;
