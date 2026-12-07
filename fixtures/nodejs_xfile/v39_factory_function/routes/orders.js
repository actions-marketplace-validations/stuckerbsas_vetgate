const router = require('express').Router();
const createOrders = require('../services/orders');
const db = require('../db');
const orders = createOrders(db);
router.get('/orders', async (req, res) => {
  res.json(await orders.lookup(req.query.id));
});
module.exports = router;
