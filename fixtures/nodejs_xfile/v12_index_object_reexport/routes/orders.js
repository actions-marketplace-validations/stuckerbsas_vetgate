const router = require('express').Router();
const { orders } = require('../services');
router.get('/orders', async (req, res) => {
  res.json(await orders.search(req.query.q));
});
module.exports = router;
