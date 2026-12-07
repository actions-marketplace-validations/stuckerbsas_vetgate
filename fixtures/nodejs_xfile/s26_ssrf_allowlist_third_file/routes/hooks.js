const router = require('express').Router();
const notify = require('../lib/notify');
const { allowedTarget } = require('../lib/allow');
router.post('/hooks', async (req, res) => {
  await notify.send(allowedTarget(req.body.callback), { ok: true });
  res.sendStatus(202);
});
module.exports = router;
