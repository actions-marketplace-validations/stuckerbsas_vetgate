const router = require('express').Router();
const orders = require('../services/orders');
const { toId } = require('../validators/ids');
router.get('/orders', async (req, res) => {
  const id = toId(req.query.id);
  res.json(await orders.lookup(id));
});
module.exports = router;
