const router = require('express').Router();
const orders = require('../services/orders');
router.get('/orders', async (req, res) => {
  res.json(await orders.page(req.query.limit));
});
module.exports = router;
