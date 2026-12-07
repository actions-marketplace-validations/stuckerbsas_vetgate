const router = require('express').Router();
const orders = require('../services/orders');
const { requireUuid } = require('../validators/uuid');
router.get('/orders/:id', async (req, res) => {
  res.json(await orders.lookup(requireUuid(req.params.id)));
});
module.exports = router;
