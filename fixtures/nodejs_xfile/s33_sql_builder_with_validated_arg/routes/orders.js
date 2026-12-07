const router = require('express').Router();
const queries = require('../lib/queries');
const { toId } = require('../lib/ids');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const sql = queries.orderById(toId(req.query.id));
  res.json(await db.query(sql));
});
module.exports = router;
