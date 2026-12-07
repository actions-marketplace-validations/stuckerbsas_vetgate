const router = require('express').Router();
const { normalize } = require('../lib/text');
const db = require('../db');
router.get('/people', async (req, res) => {
  const name = normalize(req.query.name);
  res.json(await db.query("SELECT * FROM people WHERE name = '" + name + "'")); // EXPECT: SQL_INJ
});
module.exports = router;
