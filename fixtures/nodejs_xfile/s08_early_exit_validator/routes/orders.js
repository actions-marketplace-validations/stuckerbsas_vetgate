const router = require('express').Router();
const orders = require('../services/orders');
router.get('/orders', async (req, res) => {
  const id = req.query.id;
  if (!/^\d+$/.test(id)) return res.sendStatus(400);
  res.json(await orders.lookup(id));
});
module.exports = router;
