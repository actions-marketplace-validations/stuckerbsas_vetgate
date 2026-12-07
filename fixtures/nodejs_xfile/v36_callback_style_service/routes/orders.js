const router = require('express').Router();
const orders = require('../services/orders');
router.get('/orders', (req, res) => {
  orders.lookup(req.query.id, (err, rows) => res.json(rows));
});
module.exports = router;
