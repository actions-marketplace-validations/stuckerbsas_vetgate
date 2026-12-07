const router = require('express').Router();
const queries = require('../lib/queries');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const q = queries.orderById(req.query.id);
  res.json(await db.query(q.text, q.values));
});
module.exports = router;
