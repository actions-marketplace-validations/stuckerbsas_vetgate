const router = require('express').Router();
const { OrderRepo } = require('../repo/OrderRepo');
const repo = new OrderRepo();
router.get('/orders', async (req, res) => {
  res.json(await repo.byCustomer(req.query.customer));
});
module.exports = router;
