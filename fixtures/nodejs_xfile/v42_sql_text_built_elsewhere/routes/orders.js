const router = require('express').Router();
const queries = require('../lib/queries');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const sql = queries.orderById(req.query.id);
  res.json(await db.query(sql)); // EXPECT: SQL_INJ
});
module.exports = router;
