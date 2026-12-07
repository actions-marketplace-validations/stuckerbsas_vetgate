const router = require('express').Router();
const { requireValue } = require('../lib/require');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const id = req.query.id;
  requireValue(id);
  res.json(await db.query(`SELECT * FROM orders WHERE id = ${id}`)); // EXPECT: SQL_INJ
});
module.exports = router;
