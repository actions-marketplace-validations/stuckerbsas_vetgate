const router = require('express').Router();
const service = require('../services/orderService');
router.get('/orders', async (req, res) => {
  res.json(await service.search(req.query.q));
});
module.exports = router;
