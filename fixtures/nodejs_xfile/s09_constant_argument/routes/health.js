const router = require('express').Router();
const orders = require('../services/orders');
router.get('/health', async (req, res) => {
  res.json(await orders.lookup('42'));
});
module.exports = router;
