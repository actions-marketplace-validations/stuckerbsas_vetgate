const router = require('express').Router();
const { getFilter } = require('../lib/filters');
const db = require('../db');
router.get('/items', async (req, res) => {
  const filter = getFilter(req);
  const rows = await db.query(`SELECT * FROM items WHERE kind = '${filter}'`); // EXPECT: SQL_INJ
  res.json(rows);
});
module.exports = router;
