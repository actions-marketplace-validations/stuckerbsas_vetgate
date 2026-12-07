const router = require('express').Router();
const orders = require('../services/orderService');
router.get('/:id', async (req, res) => {
  res.json(await orders.byId(req.params.id));
});
module.exports = router;
