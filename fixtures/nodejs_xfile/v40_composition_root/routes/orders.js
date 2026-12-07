const router = require('express').Router();
const { orders } = require('../container');
router.get('/orders', async (req, res) => {
  res.json(await orders.lookup(req.query.id));
});
module.exports = router;
