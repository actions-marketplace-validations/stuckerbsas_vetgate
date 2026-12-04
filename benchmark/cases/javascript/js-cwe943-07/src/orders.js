const express = require('express');
const mongoose = require('mongoose');
const Order = mongoose.model('Order', new mongoose.Schema({ status: String, total: Number }));
const app = express();

app.get('/orders/open', async (req, res) => {
  const orders = await Order.find({ status: 'open' }).sort({ _id: -1 }).limit(100);
  res.json(orders);
});

app.listen(3000);
