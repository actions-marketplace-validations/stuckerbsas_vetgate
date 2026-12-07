const router = require('express').Router();
const orders = require('../services/orders');
const { safeDirection } = require('../validators/sort');
router.get('/orders', async (req, res) => {
  res.json(await orders.list(safeDirection(req.query.dir)));
});
module.exports = router;
