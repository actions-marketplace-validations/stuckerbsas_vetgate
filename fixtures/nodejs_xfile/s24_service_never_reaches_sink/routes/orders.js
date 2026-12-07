const router = require('express').Router();
const audit = require('../services/audit');
router.get('/orders', async (req, res) => {
  await audit.record(req.query.id);
  res.sendStatus(204);
});
module.exports = router;
