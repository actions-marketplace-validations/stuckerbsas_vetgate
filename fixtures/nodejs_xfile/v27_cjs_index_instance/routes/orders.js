const router = require('express').Router();
const { orderService } = require('../services');
router.get('/orders', async (req, res) => {
  res.json(await orderService.lookup(req.query.id));
});
module.exports = router;
