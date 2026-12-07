const router = require('express').Router();
const { tableName } = require('../lib/config');
const db = require('../db');
router.get('/items', async (req, res) => {
  res.json(await db.query(`SELECT * FROM ${tableName(req)}`));
});
module.exports = router;
