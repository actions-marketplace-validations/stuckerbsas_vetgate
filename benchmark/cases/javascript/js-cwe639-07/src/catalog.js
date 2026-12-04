const express = require('express');
const Product = require('./models/product');
const router = express.Router();

router.get('/public/products/:id', async (req, res) => {
  const product = await Product.findById(req.params.id);
  if (!product) return res.sendStatus(404);
  res.json(product);
});

module.exports = router;
