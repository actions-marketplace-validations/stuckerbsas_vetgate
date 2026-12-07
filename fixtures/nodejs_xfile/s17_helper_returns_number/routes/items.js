const router = require('express').Router();
const { getLimit } = require('../lib/filters');
const db = require('../db');
router.get('/items', async (req, res) => {
  const limit = getLimit(req);
  res.json(await db.query(`SELECT * FROM items LIMIT ${limit}`));
});
module.exports = router;
