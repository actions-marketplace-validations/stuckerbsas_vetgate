const express = require('express');
const Order = require('../models/order');
const requireAuth = require('../middleware/requireAuth');
const router = express.Router();

router.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  if (!order) return res.sendStatus(404);
  res.json(order);
});

module.exports = router;
