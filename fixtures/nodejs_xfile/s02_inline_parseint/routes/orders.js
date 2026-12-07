const router = require('express').Router();
const orders = require('../services/orders');
router.get('/orders', async (req, res) => {
  res.json(await orders.lookup(parseInt(req.query.id, 10)));
});
module.exports = router;
