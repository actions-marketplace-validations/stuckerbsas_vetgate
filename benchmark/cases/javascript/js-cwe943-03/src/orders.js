const express = require('express');
const mongoose = require('mongoose');
const Order = mongoose.model('Order', new mongoose.Schema({ status: String, total: Number }));
const app = express();
app.use(express.json());

app.post('/orders/search', async (req, res) => {
  const filter = req.body.filter;
  const orders = await Order.find(filter).sort({ _id: -1 });
  res.json(orders);
});

app.listen(3000);
