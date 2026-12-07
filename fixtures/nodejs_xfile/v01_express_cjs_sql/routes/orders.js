const express = require('express');
const orderService = require('../services/orders');
const router = express.Router();
router.get('/orders', async (req, res) => {
  const rows = await orderService.lookup(req.query.id);
  res.json(rows);
});
module.exports = router;
