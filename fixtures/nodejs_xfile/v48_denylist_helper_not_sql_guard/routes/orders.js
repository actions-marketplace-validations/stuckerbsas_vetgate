const router = require('express').Router();
const { looksOk } = require('../lib/check');
const db = require('../db');
router.get('/orders', async (req, res) => {
  const name = req.query.name;
  if (!looksOk(name)) return res.status(400).end();
  res.json(await db.query(`SELECT * FROM orders WHERE name = '${name}'`)); // EXPECT: SQL_INJ
});
module.exports = router;
