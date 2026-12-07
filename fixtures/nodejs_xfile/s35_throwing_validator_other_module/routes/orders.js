const router = require('express').Router();
const { assertColumn } = require('../lib/columns');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const col = req.query.sort;
  assertColumn(col);
  res.json(await db.query(`SELECT * FROM orders ORDER BY ${col}`));
});
module.exports = router;
