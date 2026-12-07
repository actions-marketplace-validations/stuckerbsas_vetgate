const router = require('express').Router();
const orders = require('../services/orders');
router.get('/orders', async (req, res) => {
  res.json(await orders.sorted(req.query.sort));
});
module.exports = router;
