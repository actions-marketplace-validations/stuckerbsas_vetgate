const router = require('express').Router();
const notify = require('../lib/notify');
router.post('/hooks', async (req, res) => {
  await notify.send(req.body.callback, { ok: true });
  res.sendStatus(202);
});
module.exports = router;
